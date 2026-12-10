// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * IS-IS Rout(e)ing protocol - isis_pfpacket.c
 *
 * Copyright (C) 2001,2002    Sampo Saaristo
 *                            Tampere University of Technology
 *                            Institute of Communications Engineering
 */

#include <zebra.h>
#if ISIS_METHOD == ISIS_METHOD_PFPACKET
#include <net/ethernet.h> /* the L2 protocols */
#include "linux/if_packet.h"
#include <linux/filter.h>

#include "log.h"
#include "network.h"
#include "stream.h"
#include "if.h"
#include "lib_errors.h"
#include "vrf.h"

#include "isisd/isis_constants.h"
#include "isisd/isis_common.h"
#include "isisd/isis_circuit.h"
#include "isisd/isis_flags.h"
#include "isisd/isisd.h"
#include "isisd/isis_constants.h"
#include "isisd/isis_circuit.h"
#include "isisd/isis_network.h"

#include "privs.h"

static const struct sock_filter isis_raw_filter[] = {
	{ 0x28, 0, 0, 12 },	      /* ldh ether type/length */
	{ 0x15, 8, 0, 0x8870 },	      /* extended LLC */
	{ 0x15, 13, 0, 0x00fe },      /* no-LLC P2P, or length 254 */
	{ 0x25, 21, 0, MAX_LLC_LEN }, /* non-IS-IS Ethernet type */
	{ 0x28, 0, 0, 14 },	      /* LLC DSAP/SSAP */
	{ 0x15, 0, 19, 0xfefe },      /* reject */
	{ 0x30, 0, 0, 16 },	      /* LLC control */
	{ 0x15, 0, 17, 0x03 },	      /* reject */
	{ 0x06, 0, 0, 0xffff },	      /* accept */
	{ 0x06, 0, 0, 0 },	      /* reject */
	{ 0x28, 0, 0, 14 },	      /* extended LLC DSAP/SSAP */
	{ 0x15, 0, 13, 0xfefe },
	{ 0x30, 0, 0, 16 },
	{ 0x15, 0, 11, 0x03 },
	{ 0x06, 0, 0, 0xffff },
	{ 0x06, 0, 0, 0 },
	{ 0x30, 0, 0, 14 }, /* true P2P PDU begins with IS-IS NID */
	{ 0x15, 1, 2, ISO10589_ISIS },
	{ 0x06, 0, 0, 0 }, /* not P2P: try LLC length 254 */
	{ 0x06, 0, 0, 0xffff },
	{ 0x28, 0, 0, 14 },
	{ 0x15, 0, 3, 0xfefe },
	{ 0x30, 0, 0, 16 },
	{ 0x15, 0, 1, 0x03 },
	{ 0x06, 0, 0, 0xffff },
	{ 0x06, 0, 0, 0 },
};

static const struct sock_fprog isis_raw_bpf = {
	.len = array_size(isis_raw_filter),
	.filter = (struct sock_filter *)isis_raw_filter,
};

/*
 * Table 9 - Architectural constants for use with ISO 8802 subnetworks
 * ISO 10589 - 8.4.8
 */

static const uint8_t ALL_L1_ISS[6] = {0x01, 0x80, 0xC2, 0x00, 0x00, 0x14};
static const uint8_t ALL_L2_ISS[6] = {0x01, 0x80, 0xC2, 0x00, 0x00, 0x15};
static const uint8_t ALL_ISS[6] = {0x09, 0x00, 0x2B, 0x00, 0x00, 0x05};
static const uint8_t ALL_ESS[6] = {0x09, 0x00, 0x2B, 0x00, 0x00, 0x04};
static const uint8_t ALL_L1_MI_ISS[6] = { 0x01, 0x00, 0x5E, 0x90, 0x00, 0x02 };
static const uint8_t ALL_L2_MI_ISS[6] = { 0x01, 0x00, 0x5E, 0x90, 0x00, 0x03 };

static uint8_t discard_buff[8192];

/*
 * if level is 0 we are joining p2p multicast
 * FIXME: and the p2p multicast being ???
 */
static int isis_multicast_join(int fd, int registerto, int if_num)
{
	struct packet_mreq mreq;

	memset(&mreq, 0, sizeof(mreq));
	mreq.mr_ifindex = if_num;
	if (registerto) {
		mreq.mr_type = PACKET_MR_MULTICAST;
		mreq.mr_alen = ETH_ALEN;
		if (registerto == 1)
			memcpy(&mreq.mr_address, ALL_L1_ISS, ETH_ALEN);
		else if (registerto == 2)
			memcpy(&mreq.mr_address, ALL_L2_ISS, ETH_ALEN);
		else if (registerto == 3)
			memcpy(&mreq.mr_address, ALL_ISS, ETH_ALEN);
		else if (registerto == 4)
			memcpy(&mreq.mr_address, ALL_L1_MI_ISS, ETH_ALEN);
		else if (registerto == 5)
			memcpy(&mreq.mr_address, ALL_L2_MI_ISS, ETH_ALEN);
		else
			memcpy(&mreq.mr_address, ALL_ESS, ETH_ALEN);

	} else {
		mreq.mr_type = PACKET_MR_ALLMULTI;
	}
#ifdef EXTREME_DEBUG
	if (IS_DEBUG_EVENTS)
		zlog_debug(
			"%s: fd=%d, reg_to=%d, if_num=%d, address = %02x:%02x:%02x:%02x:%02x:%02x",
			__func__, fd, registerto, if_num, mreq.mr_address[0],
			mreq.mr_address[1], mreq.mr_address[2],
			mreq.mr_address[3], mreq.mr_address[4],
			mreq.mr_address[5]);
#endif /* EXTREME_DEBUG */
	if (setsockopt(fd, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &mreq,
		       sizeof(struct packet_mreq))) {
		zlog_warn("%s: setsockopt(): %s", __func__,
			  safe_strerror(errno));
		return ISIS_WARNING;
	}

	return ISIS_OK;
}

static int open_packet_socket(struct isis_circuit *circuit)
{
	struct sockaddr_ll s_addr;
	int fd, tx_fd, retval = ISIS_OK;
	struct vrf *vrf = NULL;

	vrf = circuit->interface->vrf;

	if (if_is_broadcast(circuit->interface)) {
		/* Keep transmission on SOCK_DGRAM, but protocol 0 prevents this
		 * socket from queuing unrelated received frames. */
		tx_fd = vrf_socket(PF_PACKET, SOCK_DGRAM, 0, vrf->vrf_id, vrf->name);
		if (tx_fd < 0) {
			zlog_warn("%s: transmit socket() failed %s", __func__,
				  safe_strerror(errno));
			return ISIS_WARNING;
		}
		fd = vrf_socket(PF_PACKET, SOCK_RAW, htons(ETH_P_ALL), vrf->vrf_id, vrf->name);
		if (fd < 0) {
			zlog_warn("%s: raw socket() failed %s", __func__, safe_strerror(errno));
			close(tx_fd);
			return ISIS_WARNING;
		}
	} else {
		tx_fd = 0;
		fd = vrf_socket(PF_PACKET, SOCK_DGRAM, htons(ETH_P_ALL), vrf->vrf_id, vrf->name);
		if (fd < 0) {
			zlog_warn("%s: socket() failed %s", __func__, safe_strerror(errno));
			return ISIS_WARNING;
		}
	}

	int val = 1;
	if (setsockopt(fd, SOL_PACKET, PACKET_AUXDATA, &val, sizeof(val)) == -1 &&
	    errno != ENOPROTOOPT) {
		zlog_warn("%s: PACKET_AUXDATA failed: %s", __func__,
			  safe_strerror(errno));
	}

	if (tx_fd &&
	    setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &isis_raw_bpf, sizeof(isis_raw_bpf))) {
		zlog_warn("%s: SO_ATTACH_FILTER failed: %s", __func__,
			  safe_strerror(errno));
	}

	/*
	 * Bind to the physical interface
	 */
	memset(&s_addr, 0, sizeof(s_addr));
	s_addr.sll_family = AF_PACKET;
	s_addr.sll_protocol = htons(ETH_P_ALL);
	s_addr.sll_ifindex = circuit->interface->ifindex;

	if (bind(fd, (struct sockaddr *)(&s_addr), sizeof(struct sockaddr_ll))
	    < 0) {
		zlog_warn("%s: bind() failed: %s", __func__,
			  safe_strerror(errno));
		close(fd);
		if (tx_fd)
			close(tx_fd);
		return ISIS_WARNING;
	}

	circuit->fd = fd;
	circuit->tx_fd = tx_fd;

	if (if_is_broadcast(circuit->interface)) {
		/*
		 * Join to multicast groups
		 * according to
		 * 8.4.2 - Broadcast subnetwork IIH PDUs
		 * FIXME: is there a case only one will fail??
		 */
		if (circuit->area->iid) {
			retval |= isis_multicast_join(circuit->fd, 4, circuit->interface->ifindex);
			retval |= isis_multicast_join(circuit->fd, 5, circuit->interface->ifindex);
			/* P2P-over-LAN must observe legacy IIHs for capability
			 * detection, including on an MI-only interface. */
			if (circuit->circ_type == CIRCUIT_T_P2P) {
				retval |= isis_multicast_join(circuit->fd, 1,
							      circuit->interface->ifindex);
				retval |= isis_multicast_join(circuit->fd, 2,
							      circuit->interface->ifindex);
				retval |= isis_multicast_join(circuit->fd, 3,
							      circuit->interface->ifindex);
			}
		} else {
			/* joining ALL_L1_ISS */
			retval |= isis_multicast_join(circuit->fd, 1, circuit->interface->ifindex);
			/* joining ALL_L2_ISS */
			retval |= isis_multicast_join(circuit->fd, 2, circuit->interface->ifindex);
			/* RFC 5309 P2P-over-LAN uses ALL_ISS. */
			retval |= isis_multicast_join(circuit->fd, 3, circuit->interface->ifindex);
		}
	} else {
		retval = isis_multicast_join(circuit->fd, 0,
					     circuit->interface->ifindex);
	}

	if (retval != ISIS_OK) {
		if (circuit->tx_fd)
			close(circuit->tx_fd);
		circuit->tx_fd = 0;
		close(circuit->fd);
		circuit->fd = 0;
	}

	return retval;
}

/*
 * Create the socket and set the tx/rx funcs
 */
int isis_sock_init(struct isis_circuit *circuit)
{
	int retval = ISIS_OK;

	frr_with_privs(&isisd_privs) {

		retval = open_packet_socket(circuit);

		if (retval != ISIS_OK) {
			zlog_warn("%s: could not initialize the socket",
				  __func__);
			break;
		}

	/* Assign Rx and Tx callbacks are based on real if type */
		if (if_is_broadcast(circuit->interface)) {
			circuit->tx = isis_send_pdu_bcast;
			circuit->rx = isis_recv_pdu_bcast;
		} else if (if_is_pointopoint(circuit->interface)) {
			circuit->tx = isis_send_pdu_p2p;
			circuit->rx = isis_recv_pdu_p2p;
		} else {
			zlog_warn("%s: unknown circuit type", __func__);
			retval = ISIS_WARNING;
			break;
		}
	}

	return retval;
}

static inline int llc_check(uint8_t *llc)
{
	if (*llc != ISO_SAP || *(llc + 1) != ISO_SAP || *(llc + 2) != 3)
		return 0;

	return 1;
}

int isis_recv_pdu_bcast(struct isis_circuit *circuit, uint8_t *ssnpa)
{
	int bytesread, addr_len;
	struct sockaddr_ll s_addr;
	struct ether_header *eth;
	uint8_t llc[LLC_LEN];

	addr_len = sizeof(s_addr);

	memset(&s_addr, 0, sizeof(s_addr));

	uint8_t first[ETHER_HDR_LEN + LLC_LEN];

	bytesread = recvfrom(circuit->fd, first, sizeof(first), MSG_PEEK,
			     (struct sockaddr *)&s_addr, (socklen_t *)&addr_len);

	if ((bytesread < 0)
	    || (s_addr.sll_ifindex != (int)circuit->interface->ifindex)) {
		if (bytesread < 0) {
			zlog_warn(
				"%s: ifname %s, fd %d, bytesread %d, recvfrom(): %s",
				__func__, circuit->interface->name, circuit->fd,
				bytesread, safe_strerror(errno));
		}
		if (s_addr.sll_ifindex != (int)circuit->interface->ifindex) {
			zlog_warn(
				"packet is received on multiple interfaces: socket interface %d, circuit interface %d, packet type %u",
				s_addr.sll_ifindex, circuit->interface->ifindex,
				s_addr.sll_pkttype);
		}

		/* get rid of the packet */
		bytesread = recvfrom(circuit->fd, discard_buff,
				     sizeof(discard_buff), MSG_DONTWAIT,
				     (struct sockaddr *)&s_addr,
				     (socklen_t *)&addr_len);

		if (bytesread < 0)
			zlog_warn("%s: recvfrom() failed", __func__);

		return ISIS_WARNING;
	}
	eth = (struct ether_header *)first;
	uint16_t ether_type = ntohs(eth->ether_type);
	size_t l2_offset = ETHER_HDR_LEN;
	bool has_llc = ether_type <= MAX_LLC_LEN || ether_type == ETHERTYPE_EXT_LLC;

	if (has_llc) {
		memcpy(llc, first + ETHER_HDR_LEN, LLC_LEN);
		l2_offset += LLC_LEN;
	}

	/*
	 * Filtering by LLC, protocol, and packets sent by this host.
	 */
	if (!has_llc || !llc_check(llc) || s_addr.sll_pkttype == PACKET_OUTGOING) {
		/*  Read the packet into discard buff */
		bytesread = recvfrom(circuit->fd, discard_buff,
				     sizeof(discard_buff), MSG_DONTWAIT,
				     (struct sockaddr *)&s_addr,
				     (socklen_t *)&addr_len);
		if (bytesread < 0)
			zlog_warn("%s: recvfrom() failed", __func__);
		return ISIS_WARNING;
	}

	/* Ensure that we have enough space for a padded PDU plus L2. */
	unsigned int max_size =
		circuit->interface->mtu > circuit->interface->mtu6
			? circuit->interface->mtu
			: circuit->interface->mtu6;
	uint8_t temp_buff[max_size + ETHER_HDR_LEN + LLC_LEN];

	union {
		struct cmsghdr cmsg;
		char buf[CMSG_SPACE(sizeof(struct tpacket_auxdata))];
	} cmsg_buf;
	struct iovec iov;
	struct msghdr msg;
	memset(&cmsg_buf, 0x00, sizeof(cmsg_buf));
	memset(&iov, 0x00, sizeof(iov));
	memset(&msg, 0x00, sizeof(msg));

	iov.iov_base = temp_buff;
	iov.iov_len = sizeof(temp_buff);

	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;

	msg.msg_name = &s_addr;
	msg.msg_namelen = addr_len;

	msg.msg_control = &cmsg_buf;
	msg.msg_controllen = sizeof(cmsg_buf);

	bytesread = recvmsg(circuit->fd, &msg, MSG_DONTWAIT);
	if (bytesread < ETHER_HDR_LEN + LLC_LEN) {
		if (bytesread < 0)
			zlog_warn("%s: recvfrom() failed", __func__);
		else
			zlog_warn("%s: packet too short", __func__);
		return ISIS_WARNING;
	}

	bool vlan_packet = false;

	for (struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg); cmsg;
	     cmsg = CMSG_NXTHDR(&msg, cmsg)) {
		if (cmsg->cmsg_len >= CMSG_LEN(sizeof(struct tpacket_auxdata)) &&
		    cmsg->cmsg_level == SOL_PACKET &&
		    cmsg->cmsg_type == PACKET_AUXDATA) {
			struct tpacket_auxdata *aux =
				(struct tpacket_auxdata *)CMSG_DATA(cmsg);

			if (aux && (aux->tp_status & TP_STATUS_VLAN_VALID))
				vlan_packet = true;
			break;
		}
	}

	if (vlan_packet)
		return ISIS_WARNING;
	eth = (struct ether_header *)temp_buff;
	circuit->recv_dst_known = true;
	circuit->recv_dst_is_mi = !memcmp(eth->ether_dhost, ALL_L1_MI_ISS, ETH_ALEN) ||
				  !memcmp(eth->ether_dhost, ALL_L2_MI_ISS, ETH_ALEN);
	stream_write(circuit->rcv_stream, temp_buff + l2_offset, bytesread - l2_offset);
	memcpy(ssnpa, eth->ether_shost, ETH_ALEN);

	return ISIS_OK;
}

int isis_recv_pdu_p2p(struct isis_circuit *circuit, uint8_t *ssnpa)
{
	int addr_len;
	struct sockaddr_ll s_addr;

	memset(&s_addr, 0, sizeof(s_addr));
	addr_len = sizeof(s_addr);

	/* True point-to-point links may have non-Ethernet L2 headers. They use
	 * the original SOCK_DGRAM receive path; destination-MAC separation is
	 * not applicable there. */
	(void)stream_recvfrom(circuit->rcv_stream, circuit->fd, circuit->interface->mtu, 0,
			      (struct sockaddr *)&s_addr, (socklen_t *)&addr_len);
	if (s_addr.sll_pkttype == PACKET_OUTGOING) {
		return ISIS_WARNING;
	}

	/* If we don't have protocol type 0x00FE which is
	 * ISO over GRE we exit with pain :)
	 */
	if (ntohs(s_addr.sll_protocol) != 0x00FE) {
		zlog_warn("%s: protocol mismatch(): %X", __func__,
			  ntohs(s_addr.sll_protocol));
		return ISIS_WARNING;
	}

	circuit->recv_dst_known = false;
	circuit->recv_dst_is_mi = false;
	memcpy(ssnpa, s_addr.sll_addr, MIN((size_t)s_addr.sll_halen, ETH_ALEN));

	return ISIS_OK;
}

int isis_send_pdu_bcast(struct isis_circuit *circuit, int level)
{
	struct msghdr msg;
	struct iovec iov[2];
	char temp_buff[LLC_LEN];

	/* we need to do the LLC in here because of P2P circuits, which will
	 * not need it
	 */
	struct sockaddr_ll sa;

	stream_set_getp(circuit->snd_stream, 0);
	memset(&sa, 0, sizeof(sa));
	sa.sll_family = AF_PACKET;

	size_t frame_size = stream_get_endp(circuit->snd_stream) + LLC_LEN;
	sa.sll_protocol = htons(isis_ethertype(frame_size));
	sa.sll_ifindex = circuit->interface->ifindex;
	sa.sll_halen = ETH_ALEN;
	if (circuit->area->iid) {
		if (isis_circuit_suppressed_by_legacy_peer(circuit))
			return ISIS_OK;
		memcpy(&sa.sll_addr, level == 1 ? ALL_L1_MI_ISS : ALL_L2_MI_ISS, ETH_ALEN);
	} else if (circuit->circ_type == CIRCUIT_T_P2P)
		memcpy(&sa.sll_addr, ALL_ISS, ETH_ALEN);
	else
		memcpy(&sa.sll_addr, level == 1 ? ALL_L1_ISS : ALL_L2_ISS, ETH_ALEN);

	/* on a broadcast circuit */
	/* first we put the LLC in */
	temp_buff[0] = 0xFE;
	temp_buff[1] = 0xFE;
	temp_buff[2] = 0x03;

	memset(&msg, 0, sizeof(msg));
	msg.msg_name = &sa;
	msg.msg_namelen = sizeof(struct sockaddr_ll);
	msg.msg_iov = iov;
	msg.msg_iovlen = 2;
	iov[0].iov_base = temp_buff;
	iov[0].iov_len = LLC_LEN;
	iov[1].iov_base = circuit->snd_stream->data;
	iov[1].iov_len = stream_get_endp(circuit->snd_stream);

	int tx_fd = circuit->tx_fd ? circuit->tx_fd : circuit->fd;
	if (sendmsg(tx_fd, &msg, 0) < 0) {
		zlog_warn("IS-IS pfpacket: could not transmit packet on %s: %s",
			  circuit->interface->name, safe_strerror(errno));
		if (ERRNO_IO_RETRY(errno))
			return ISIS_WARNING;
		return ISIS_ERROR;
	}
	return ISIS_OK;
}

int isis_send_pdu_p2p(struct isis_circuit *circuit, int level)
{
	struct sockaddr_ll sa;
	ssize_t rv;

	stream_set_getp(circuit->snd_stream, 0);
	memset(&sa, 0, sizeof(sa));
	sa.sll_family = AF_PACKET;
	sa.sll_ifindex = circuit->interface->ifindex;
	sa.sll_halen = ETH_ALEN;
	if (isis_circuit_suppressed_by_legacy_peer(circuit))
		return ISIS_OK;
	if (circuit->area->iid)
		memcpy(&sa.sll_addr, level == 1 ? ALL_L1_MI_ISS : ALL_L2_MI_ISS, ETH_ALEN);
	else
		memcpy(&sa.sll_addr, level == 1 ? ALL_L1_ISS : ALL_L2_ISS, ETH_ALEN);


	/* lets try correcting the protocol */
	sa.sll_protocol = htons(0x00FE);
	int tx_fd = circuit->tx_fd ? circuit->tx_fd : circuit->fd;
	rv = sendto(tx_fd, circuit->snd_stream->data, stream_get_endp(circuit->snd_stream), 0,
		    (struct sockaddr *)&sa, sizeof(struct sockaddr_ll));
	if (rv < 0) {
		zlog_warn("IS-IS pfpacket: could not transmit packet on %s: %s",
			  circuit->interface->name, safe_strerror(errno));
		if (ERRNO_IO_RETRY(errno))
			return ISIS_WARNING;
		return ISIS_ERROR;
	}
	return ISIS_OK;
}

#endif /* ISIS_METHOD == ISIS_METHOD_PFPACKET */
