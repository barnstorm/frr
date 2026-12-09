# SPDX-License-Identifier: GPL-2.0-or-later
import frrtest


class TestIsisTlvIid(frrtest.TestMultiOut):
    program = "./test_isis_tlv_iid"


TestIsisTlvIid.exit_cleanly()
