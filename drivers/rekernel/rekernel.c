// SPDX-License-Identifier: GPL-2.0-only
#include <linux/init.h>
#include <linux/ctype.h>
#include <linux/kernel.h>
#include <linux/mutex.h>
#include <linux/netlink.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/signal.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/uidgid.h>
#include <linux/workqueue.h>
#include <net/net_namespace.h>
#include <net/netlink.h>
#include <net/sock.h>
#include <uapi/linux/android/binder.h>

#ifdef CONFIG_REKERNEL_NETWORK
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/netfilter.h>
#include <linux/netfilter_ipv4.h>
#include <linux/tcp.h>
#include <net/ipv6.h>
#endif

#include <linux/rekernel.h>

#define REKERNEL_NETLINK_MIN		22
#define REKERNEL_NETLINK_MAX		26
#define REKERNEL_USER_PORT		100
#define REKERNEL_PACKET_SIZE		256
#define REKERNEL_MIN_APP_UID		10000
#define REKERNEL_MAX_SYSTEM_UID		2000
#define REKERNEL_INTERFACE_TOKEN_SIZE	140
#define REKERNEL_PARCEL_OFFSET		16

enum rekernel_binder_event {
	REKERNEL_BINDER_REPLY,
	REKERNEL_BINDER_TRANSACTION,
	REKERNEL_BINDER_BUFFER_FULL,
};

static const char * const rekernel_binder_event_names[] = {
	[REKERNEL_BINDER_REPLY] = "reply",
	[REKERNEL_BINDER_TRANSACTION] = "transaction",
	[REKERNEL_BINDER_BUFFER_FULL] = "free_buffer_full",
};

static struct sock *rekernel_netlink;
static unsigned int rekernel_netlink_unit;
static struct proc_dir_entry *rekernel_proc_dir;
static DEFINE_MUTEX(rekernel_proc_lock);

static int rekernel_send_message(const char *message, size_t length)
{
	struct sock *nlsk = READ_ONCE(rekernel_netlink);
	struct sk_buff *skb;
	struct nlmsghdr *nlh;

	if (!nlsk || !length || length > REKERNEL_PACKET_SIZE)
		return -ENOTCONN;

	skb = nlmsg_new(length, GFP_ATOMIC);
	if (!skb)
		return -ENOMEM;

	nlh = nlmsg_put(skb, 0, 0, rekernel_netlink_unit, length, 0);
	if (!nlh) {
		nlmsg_free(skb);
		return -EMSGSIZE;
	}

	memcpy(nlmsg_data(nlh), message, length);
	return netlink_unicast(nlsk, skb, REKERNEL_USER_PORT, MSG_DONTWAIT);
}

static void rekernel_remove_proc_workfn(struct work_struct *work)
{
	struct proc_dir_entry *dir;

	mutex_lock(&rekernel_proc_lock);
	dir = rekernel_proc_dir;
	rekernel_proc_dir = NULL;
	mutex_unlock(&rekernel_proc_lock);

	if (dir)
		proc_remove(dir);
}

static DECLARE_WORK(rekernel_proc_remove_work, rekernel_remove_proc_workfn);

static void rekernel_netlink_receive(struct sk_buff *skb)
{
	static const char remove_command[] = "#proc_remove";
	struct nlmsghdr *nlh;
	int remaining;

	if (!skb || NETLINK_CB(skb).portid != REKERNEL_USER_PORT)
		return;

	nlmsg_for_each_msg(nlh, nlmsg_hdr(skb), skb->len, remaining) {
		if (nlmsg_len(nlh) == sizeof(remove_command) - 1 &&
		    !memcmp(nlmsg_data(nlh), remove_command,
			    sizeof(remove_command) - 1))
			schedule_work(&rekernel_proc_remove_work);
	}
}

static struct netlink_kernel_cfg rekernel_netlink_cfg = {
	.input = rekernel_netlink_receive,
};

static int rekernel_proc_show(struct seq_file *m, void *unused)
{
	seq_printf(m, "%u\n", READ_ONCE(rekernel_netlink_unit));
	return 0;
}

static int rekernel_proc_open(struct inode *inode, struct file *file)
{
	return single_open(file, rekernel_proc_show, NULL);
}

static const struct proc_ops rekernel_proc_ops = {
	.proc_open = rekernel_proc_open,
	.proc_read = seq_read,
	.proc_lseek = seq_lseek,
	.proc_release = single_release,
};

static bool rekernel_uid_is_app(struct task_struct *task)
{
	return task && __kuid_val(task_uid(task)) >= REKERNEL_MIN_APP_UID;
}

static bool rekernel_uid_is_system(struct task_struct *task)
{
	return task && __kuid_val(task_uid(task)) <= REKERNEL_MAX_SYSTEM_UID;
}

static void rekernel_send_binder_event(enum rekernel_binder_event event,
				       struct task_struct *src,
				       struct task_struct *dst,
				       bool oneway,
				       struct binder_transaction_data *tr)
{
	char packet[REKERNEL_PACKET_SIZE];
	char token[REKERNEL_INTERFACE_TOKEN_SIZE + 1] = { 0 };
	size_t copied, pos;
	unsigned int out = 0;
	int length;

	if (!src || !dst || src == dst ||
	    !rekernel_task_frozen(dst) ||
	    __kuid_val(task_uid(src)) == __kuid_val(task_uid(dst)))
		return;

	if (event == REKERNEL_BINDER_REPLY && !rekernel_uid_is_system(dst))
		return;
	if (event == REKERNEL_BINDER_TRANSACTION && !rekernel_uid_is_app(dst))
		return;

	if (event == REKERNEL_BINDER_TRANSACTION && oneway && tr &&
	    tr->code >= 29 && tr->code <= 32 &&
	    tr->data_size > REKERNEL_PARCEL_OFFSET + sizeof(u16)) {
		char parcel[REKERNEL_INTERFACE_TOKEN_SIZE];

		copied = min_t(size_t, tr->data_size, sizeof(parcel));
		if (!copy_from_user(parcel,
				    (const void __user *)(uintptr_t)tr->data.ptr.buffer,
				    copied)) {
			for (pos = REKERNEL_PARCEL_OFFSET;
			     pos + 1 < copied && out < sizeof(token) - 1;
			     pos += sizeof(u16)) {
				unsigned char low = parcel[pos];
				unsigned char high = parcel[pos + 1];

				if (!low && !high)
					break;
				if (high || !(isalnum(low) || low == '.' ||
					      low == '_' || low == '$'))
					low = '_';
				token[out++] = low;
			}
		}
	}

	if (event == REKERNEL_BINDER_TRANSACTION && oneway && token[0])
		length = scnprintf(packet, sizeof(packet),
			"type=Binder,bindertype=%s,oneway=1,from_pid=%d,from=%u,target_pid=%d,target=%u,rpc_name=%s,code=%u;",
			rekernel_binder_event_names[event], task_tgid_nr(src),
			__kuid_val(task_uid(src)), task_tgid_nr(dst),
			__kuid_val(task_uid(dst)), token, tr->code);
	else
		length = scnprintf(packet, sizeof(packet),
			"type=Binder,bindertype=%s,oneway=%u,from_pid=%d,from=%u,target_pid=%d,target=%u;",
			rekernel_binder_event_names[event], oneway,
			task_tgid_nr(src), __kuid_val(task_uid(src)),
			task_tgid_nr(dst), __kuid_val(task_uid(dst)));

	rekernel_send_message(packet, length);
}

void rekernel_binder_transaction(bool reply, struct task_struct *src,
				 struct task_struct *dst, bool oneway,
				 struct binder_transaction_data *tr)
{
	rekernel_send_binder_event(reply ? REKERNEL_BINDER_REPLY :
				   REKERNEL_BINDER_TRANSACTION,
				   src, dst, oneway, tr);
}

void rekernel_binder_async_pressure(struct task_struct *src,
				    struct task_struct *dst)
{
	char packet[REKERNEL_PACKET_SIZE];
	int length;

	if (!src || !dst || !rekernel_task_frozen(dst) || src == dst ||
	    __kuid_val(task_uid(src)) == __kuid_val(task_uid(dst)))
		return;

	length = scnprintf(packet, sizeof(packet),
		"type=Binder,bindertype=%s,oneway=1,from_pid=%d,from=%u,target_pid=%d,target=%u;",
		rekernel_binder_event_names[REKERNEL_BINDER_BUFFER_FULL],
		task_tgid_nr(src), __kuid_val(task_uid(src)), task_tgid_nr(dst),
		__kuid_val(task_uid(dst)));
	rekernel_send_message(packet, length);
}

void rekernel_signal(struct task_struct *src, struct task_struct *dst, int sig)
{
	char packet[REKERNEL_PACKET_SIZE];
	int length;

	if (!src || !dst || !rekernel_task_frozen(dst))
		return;

	switch (sig) {
	case SIGKILL:
	case SIGTERM:
	case SIGABRT:
	case SIGQUIT:
		break;
	default:
		return;
	}

	length = scnprintf(packet, sizeof(packet),
		"type=Signal,signal=%d,killer_pid=%d,killer=%u,dst_pid=%d,dst=%u;",
		sig, task_tgid_nr(src), __kuid_val(task_uid(src)),
		task_tgid_nr(dst), __kuid_val(task_uid(dst)));
	rekernel_send_message(packet, length);
}

#ifdef CONFIG_REKERNEL_NETWORK
static int rekernel_tcp_packet_info(struct sk_buff *skb, u8 family,
				    int *data_length, bool *control_packet)
{
	int network_offset = skb_network_offset(skb);
	struct tcphdr *th;
	unsigned int tcp_offset, ip_header_len, tcp_header_len;
	unsigned int packet_length;

	if (network_offset < 0)
		return -EINVAL;

	if (family == NFPROTO_IPV4) {
		struct iphdr *iph;

		if (!pskb_may_pull(skb, network_offset + sizeof(*iph)))
			return -EINVAL;
		iph = (struct iphdr *)(skb->data + network_offset);
		if (iph->version != 4 || iph->ihl < 5 ||
		    iph->protocol != IPPROTO_TCP)
			return -EPROTONOSUPPORT;
		ip_header_len = iph->ihl * 4;
		packet_length = ntohs(iph->tot_len);
		if (packet_length < ip_header_len + sizeof(*th) ||
		    packet_length > skb->len - network_offset)
			return -EINVAL;
		tcp_offset = network_offset + ip_header_len;
		if (!pskb_may_pull(skb, tcp_offset + sizeof(*th)))
			return -EINVAL;
		th = (struct tcphdr *)(skb->data + tcp_offset);
	} else {
#if IS_ENABLED(CONFIG_IPV6)
		struct ipv6hdr *ip6h;
		unsigned int offset = 0;
		u16 fragment_offset = 0;
		int fragment_flags = 0;
		int found;

		if (!pskb_may_pull(skb, network_offset + sizeof(*ip6h)))
			return -EINVAL;
		ip6h = (struct ipv6hdr *)(skb->data + network_offset);
		packet_length = ntohs(ip6h->payload_len);
		if (!packet_length ||
		    packet_length > skb->len - network_offset - sizeof(*ip6h))
			return -EINVAL;
		found = ipv6_find_hdr(skb, &offset, -1, &fragment_offset,
				      &fragment_flags);
		if (found != IPPROTO_TCP || (fragment_flags & IP6_FH_F_FRAG) ||
		    offset < sizeof(*ip6h) ||
		    offset - sizeof(*ip6h) > packet_length)
			return -EPROTONOSUPPORT;
		tcp_offset = network_offset + offset;
		if (!pskb_may_pull(skb, tcp_offset + sizeof(*th)))
			return -EINVAL;
		th = (struct tcphdr *)(skb->data + tcp_offset);
		ip_header_len = offset;
#else
		return -EPROTONOSUPPORT;
#endif
	}

	if (th->doff < sizeof(*th) / 4)
		return -EINVAL;
	tcp_header_len = th->doff * 4;
	if (family == NFPROTO_IPV4) {
		if (packet_length < ip_header_len + tcp_header_len)
			return -EINVAL;
		*data_length = packet_length - ip_header_len - tcp_header_len;
	} else {
#if IS_ENABLED(CONFIG_IPV6)
		if (packet_length < ip_header_len - sizeof(struct ipv6hdr) +
				    tcp_header_len)
			return -EINVAL;
		*data_length = packet_length -
			(ip_header_len - sizeof(struct ipv6hdr)) - tcp_header_len;
#endif
	}

	*control_packet = th->syn || th->fin || th->rst;
	return 0;
}

static unsigned int rekernel_network_hook(void *priv, struct sk_buff *skb,
					  const struct nf_hook_state *state)
{
	struct sock *sk;
	kuid_t sk_uid;
	bool control_packet;
	int data_length;
	u32 uid;
	u8 version;
	char packet[REKERNEL_PACKET_SIZE];
	int length;

	if (!skb || !state || state->hook != NF_INET_LOCAL_IN || !state->in)
		return NF_ACCEPT;

	if (rekernel_tcp_packet_info(skb, state->pf, &data_length,
				     &control_packet))
		return NF_ACCEPT;

	sk = skb_to_full_sk(skb);
	if (!sk || !sk_fullsock(sk))
		return NF_ACCEPT;
	sk_uid = sock_i_uid(sk);
	if (!uid_valid(sk_uid))
		return NF_ACCEPT;
	uid = __kuid_val(sk_uid);
	if (uid < REKERNEL_MIN_APP_UID || (!data_length && !control_packet))
		return NF_ACCEPT;

	version = state->pf == NFPROTO_IPV4 ? 4 : 6;
	length = scnprintf(packet, sizeof(packet),
		"type=Network,target=%u,proto=ipv%u,data_len=%d;",
		uid, version, data_length);
	rekernel_send_message(packet, length);
	return NF_ACCEPT;
}

static struct nf_hook_ops rekernel_nf_ops[] = {
	{
		.hook = rekernel_network_hook,
		.pf = NFPROTO_IPV4,
		.hooknum = NF_INET_LOCAL_IN,
		.priority = NF_IP_PRI_LAST,
	},
#if IS_ENABLED(CONFIG_IPV6)
	{
		.hook = rekernel_network_hook,
		.pf = NFPROTO_IPV6,
		.hooknum = NF_INET_LOCAL_IN,
		.priority = NF_IP_PRI_LAST,
	},
#endif
};

static int rekernel_netns_init(struct net *net)
{
	return nf_register_net_hooks(net, rekernel_nf_ops,
				     ARRAY_SIZE(rekernel_nf_ops));
}

static void rekernel_netns_exit(struct net *net)
{
	nf_unregister_net_hooks(net, rekernel_nf_ops,
				ARRAY_SIZE(rekernel_nf_ops));
}

static struct pernet_operations rekernel_netns_ops = {
	.init = rekernel_netns_init,
	.exit = rekernel_netns_exit,
};
#endif /* CONFIG_REKERNEL_NETWORK */

static int __init rekernel_init(void)
{
	unsigned int unit;
	char proc_name[16];
	int ret = -EADDRINUSE;

	for (unit = REKERNEL_NETLINK_MIN; unit < REKERNEL_NETLINK_MAX; unit++) {
		rekernel_netlink = netlink_kernel_create(&init_net, unit,
							 &rekernel_netlink_cfg);
		if (rekernel_netlink) {
			rekernel_netlink_unit = unit;
			break;
		}
	}
	if (!rekernel_netlink) {
		pr_err("could not allocate a Netlink protocol in range %u-%u\n",
		       REKERNEL_NETLINK_MIN, REKERNEL_NETLINK_MAX - 1);
		return ret;
	}

	rekernel_proc_dir = proc_mkdir("rekernel", NULL);
	if (!rekernel_proc_dir) {
		ret = -ENOMEM;
		goto err_netlink;
	}
	snprintf(proc_name, sizeof(proc_name), "%u", rekernel_netlink_unit);
	if (!proc_create(proc_name, 0444, rekernel_proc_dir,
			 &rekernel_proc_ops)) {
		ret = -ENOMEM;
		goto err_proc;
	}

#ifdef CONFIG_REKERNEL_NETWORK
	ret = register_pernet_subsys(&rekernel_netns_ops);
	if (ret)
		goto err_proc;
#endif

	pr_info("Re-Kernel built in: Netlink protocol %u, userspace port %u\n",
		rekernel_netlink_unit, REKERNEL_USER_PORT);
	return 0;

err_proc:
	proc_remove(rekernel_proc_dir);
	rekernel_proc_dir = NULL;
err_netlink:
	netlink_kernel_release(rekernel_netlink);
	rekernel_netlink = NULL;
	rekernel_netlink_unit = 0;
	return ret;
}
late_initcall(rekernel_init);
