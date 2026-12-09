// SPDX-License-Identifier: GPL-2.0-or-later
#include <zebra.h>

#include "memory.h"
#include "stream.h"

#include "isisd/isis_circuit.h"
#include "isisd/isis_tlvs.h"

static void unpack_iid(const uint8_t *data, size_t len, struct isis_tlvs **tlvs)
{
	struct stream *stream = stream_new(len);
	const char *log;

	stream_put(stream, data, len);
	stream_set_getp(stream, 0);
	assert(isis_unpack_tlvs(STREAM_READABLE(stream), stream, tlvs, &log) == 0);
	stream_free(stream);
}

static void test_status(const uint8_t *data, size_t len, enum isis_iid_pdu_type pdu_type,
			enum isis_iid_tlv_status expected_status, uint16_t expected_iid,
			uint16_t expected_itid)
{
	struct isis_tlvs *tlvs;
	uint16_t iid, itid;

	unpack_iid(data, len, &tlvs);
	assert(isis_tlvs_iid_status(tlvs, pdu_type, &iid, &itid) == expected_status);
	assert(iid == expected_iid);
	assert(itid == expected_itid);
	isis_free_tlvs(tlvs);
}

static void test_decode_rules(void)
{
	static const uint8_t missing[] = { ISIS_TLV_PADDING, 0 };
	static const uint8_t hello_zero[] = { ISIS_TLV_IID, 2, 0, 0 };
	static const uint8_t hello_itids[] = {
		ISIS_TLV_IID, 6, 0, 42, 0, 7, 0, 9, ISIS_TLV_IID, 4, 0, 42, 0, 11,
	};
	static const uint8_t hello_mismatched[] = {
		ISIS_TLV_IID, 4, 0, 42, 0, 7, ISIS_TLV_IID, 4, 0, 43, 0, 7,
	};
	static const uint8_t hello_no_itid[] = { ISIS_TLV_IID, 2, 0, 42 };
	static const uint8_t hello_zero_and_nonzero[] = {
		ISIS_TLV_IID, 6, 0, 42, 0, 0, 0, 7,
	};
	static const uint8_t lsp_itid[] = { ISIS_TLV_IID, 4, 0, 42, 0, 7 };
	static const uint8_t lsp_two_itids[] = { ISIS_TLV_IID, 6, 0, 42, 0, 7, 0, 9 };
	static const uint8_t lsp_duplicate_itids[] = {
		ISIS_TLV_IID, 6, 0, 42, 0, 7, 0, 7,
	};
	static const uint8_t lsp_two_tlvs[] = {
		ISIS_TLV_IID, 4, 0, 42, 0, 7, ISIS_TLV_IID, 4, 0, 42, 0, 7,
	};
	static const uint8_t malformed_length[] = { ISIS_TLV_IID, 3, 0, 42, 0 };

	test_status(missing, sizeof(missing), ISIS_IID_PDU_IIH, ISIS_IID_TLV_MISSING, 0, 0);
	test_status(hello_zero, sizeof(hello_zero), ISIS_IID_PDU_IIH, ISIS_IID_TLV_VALID, 0, 0);
	test_status(hello_itids, sizeof(hello_itids), ISIS_IID_PDU_IIH, ISIS_IID_TLV_VALID, 42, 7);
	test_status(hello_mismatched, sizeof(hello_mismatched), ISIS_IID_PDU_IIH,
		    ISIS_IID_TLV_INVALID, 42, 7);
	test_status(hello_no_itid, sizeof(hello_no_itid), ISIS_IID_PDU_IIH, ISIS_IID_TLV_INVALID,
		    42, 0);
	test_status(hello_zero_and_nonzero, sizeof(hello_zero_and_nonzero), ISIS_IID_PDU_IIH,
		    ISIS_IID_TLV_INVALID, 42, 0);
	test_status(lsp_itid, sizeof(lsp_itid), ISIS_IID_PDU_LSP, ISIS_IID_TLV_VALID, 42, 7);
	test_status(lsp_two_itids, sizeof(lsp_two_itids), ISIS_IID_PDU_LSP, ISIS_IID_TLV_INVALID,
		    42, 7);
	test_status(lsp_duplicate_itids, sizeof(lsp_duplicate_itids), ISIS_IID_PDU_LSP,
		    ISIS_IID_TLV_INVALID, 42, 7);
	test_status(lsp_two_tlvs, sizeof(lsp_two_tlvs), ISIS_IID_PDU_SNP, ISIS_IID_TLV_INVALID, 42,
		    7);
	test_status(malformed_length, sizeof(malformed_length), ISIS_IID_PDU_IIH,
		    ISIS_IID_TLV_INVALID, 0, 0);
}

static void test_encode_rules(void)
{
	struct isis_tlvs *tlvs = isis_alloc_tlvs();
	struct isis_tlvs *decoded;
	struct stream *stream = stream_new(1500);
	uint16_t itids[127];
	uint16_t iid, itid;
	const char *log;
	const uint8_t *data;

	for (size_t i = 0; i < array_size(itids); i++)
		itids[i] = i + 1;

	assert(isis_tlvs_add_iid(tlvs, 42, itids, array_size(itids)));
	assert(tlvs->iid.itids.count == 127);
	assert(isis_pack_tlvs(tlvs, stream, (size_t)-1, false, false) == 0);
	data = STREAM_DATA(stream);
	assert(data[0] == ISIS_TLV_IID);
	assert(data[1] == 254);
	assert(data[256] == ISIS_TLV_IID);
	assert(data[257] == 4);
	assert(isis_tlvs_iid_status(tlvs, ISIS_IID_PDU_IIH, &iid, &itid) == ISIS_IID_TLV_VALID);

	stream_set_getp(stream, 0);
	assert(isis_unpack_tlvs(STREAM_READABLE(stream), stream, &decoded, &log) == 0);
	assert(isis_tlvs_iid_status(decoded, ISIS_IID_PDU_IIH, &iid, &itid) == ISIS_IID_TLV_VALID);
	assert(decoded->iid.itids.count == 127);
	assert(decoded->iid.tlv_count == 2);
	assert(isis_tlvs_iid_supports_itid(decoded, 127));
	isis_free_tlvs(decoded);

	isis_free_tlvs(tlvs);
	stream_free(stream);
}

static void test_zero_iid_encoding(void)
{
	struct isis_tlvs *tlvs = isis_alloc_tlvs();
	struct stream *stream = stream_new(16);

	assert(!isis_tlvs_add_iid(tlvs, 0, (const uint16_t[]){ 7 }, 1));
	assert(isis_tlvs_add_iid(tlvs, 0, NULL, 0));
	assert(isis_pack_tlvs(tlvs, stream, (size_t)-1, false, false) == 0);
	assert(STREAM_DATA(stream)[0] == ISIS_TLV_IID);
	assert(STREAM_DATA(stream)[1] == 2);
	assert(stream_get_endp(stream) == 4);

	isis_free_tlvs(tlvs);
	stream_free(stream);
}

static void test_fragment_replication(void)
{
	static const uint8_t snp[] = {
		ISIS_TLV_IID,
		4,
		0,
		42,
		0,
		7,
		ISIS_TLV_LSP_ENTRY,
		64,
		0,
		1,
		1,
		2,
		3,
		4,
		5,
		6,
		7,
		8,
		1,
		2,
		3,
		4,
		0,
		1,
		0,
		1,
		1,
		2,
		3,
		4,
		5,
		6,
		7,
		9,
		1,
		2,
		3,
		4,
		0,
		1,
		0,
		1,
		1,
		2,
		3,
		4,
		5,
		6,
		7,
		10,
		1,
		2,
		3,
		4,
		0,
		1,
		0,
		1,
		1,
		2,
		3,
		4,
		5,
		6,
		7,
		11,
		1,
		2,
		3,
		4,
		0,
		1,
	};
	struct isis_tlvs *fragment, *tlvs;
	struct list *fragments;
	struct listnode *node;
	unsigned int fragment_count = 0;
	uint16_t iid, itid;

	unpack_iid(snp, sizeof(snp), &tlvs);
	fragments = isis_fragment_tlvs(tlvs, 50);
	isis_free_tlvs(tlvs);
	assert(fragments);

	for (ALL_LIST_ELEMENTS_RO(fragments, node, fragment)) {
		assert(isis_tlvs_iid_status(fragment, ISIS_IID_PDU_SNP, &iid, &itid) ==
		       ISIS_IID_TLV_VALID);
		assert(iid == 42 && itid == 7);
		fragment_count++;
		isis_free_tlvs(fragment);
	}
	assert(fragment_count == 2);
	list_delete(&fragments);
}

int main(int argc, char **argv)
{
	test_decode_rules();
	test_encode_rules();
	test_zero_iid_encoding();
	test_fragment_replication();
	isis_tlvs_terminate();
	puts("OK");
	return 0;
}
