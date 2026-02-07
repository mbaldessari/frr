# SPDX-License-Identifier: GPL-2.0-or-later
import frrtest


class TestTcpAo(frrtest.TestMultiOut):
    program = "./test_tcp_ao"


# Tests for TCP-AO key management
TestTcpAo.okfail("peer_tcp_ao_key_set returns success")
TestTcpAo.okfail("Key can be found after adding")
TestTcpAo.okfail("Key send_id is correct")
TestTcpAo.okfail("Key recv_id is correct")
TestTcpAo.okfail("Key algorithm is correct")
TestTcpAo.okfail("Key secret is correct")
TestTcpAo.okfail("Key is not deprecated")
TestTcpAo.okfail("Key is not preferred")
TestTcpAo.okfail("PEER_FLAG_TCP_AO is set")
TestTcpAo.okfail("First key added successfully")
TestTcpAo.okfail("Second key added successfully")
TestTcpAo.okfail("Third key added successfully")
TestTcpAo.okfail("First key can be found")
TestTcpAo.okfail("Second key can be found")
TestTcpAo.okfail("Second key is preferred")
TestTcpAo.okfail("Third key can be found")
TestTcpAo.okfail("Third key is deprecated")
TestTcpAo.okfail("Initial key added")
TestTcpAo.okfail("Key updated successfully")
TestTcpAo.okfail("Key still exists after update")
TestTcpAo.okfail("Secret was updated")
TestTcpAo.okfail("Algorithm was updated")
TestTcpAo.okfail("Deprecated flag was updated")
TestTcpAo.okfail("Preferred flag was updated")
TestTcpAo.okfail("First key added")
TestTcpAo.okfail("Second key added")
TestTcpAo.okfail("Key removed successfully")
TestTcpAo.okfail("Removed key cannot be found")
TestTcpAo.okfail("Other key still exists")
TestTcpAo.okfail("PEER_FLAG_TCP_AO still set (keys remain)")
TestTcpAo.okfail("Last key removed")
TestTcpAo.okfail("PEER_FLAG_TCP_AO cleared when no keys remain")
TestTcpAo.okfail("Empty secret is rejected")
TestTcpAo.okfail("Too long secret is rejected")
TestTcpAo.okfail("Removing non-existent key returns error")
TestTcpAo.okfail("Key (1,1) added")
TestTcpAo.okfail("Key (1,2) added")
TestTcpAo.okfail("Key (1,1) has correct secret")
TestTcpAo.okfail("Key (1,2) has correct secret")
# Note: tcp_ao_alg_name returns kernel algorithm names (hmac(md5), etc.)
TestTcpAo.okfail("HMAC-MD5 name correct")
TestTcpAo.okfail("HMAC-SHA1 name correct")
TestTcpAo.okfail("HMAC-SHA256 name correct")
TestTcpAo.okfail("CMAC-AES128 name correct")
TestTcpAo.okfail("Parse hmac-md5")
TestTcpAo.okfail("Parse hmac-sha256")
TestTcpAo.okfail("Invalid algorithm returns NONE")

# Extended tests: All supported algorithms
TestTcpAo.okfail("HMAC-MD5 key added successfully")
TestTcpAo.okfail("HMAC-MD5 algorithm stored correctly")
TestTcpAo.okfail("HMAC-SHA1 key added successfully")
TestTcpAo.okfail("HMAC-SHA1 algorithm stored correctly")
TestTcpAo.okfail("HMAC-SHA224 key added successfully")
TestTcpAo.okfail("HMAC-SHA224 algorithm stored correctly")
TestTcpAo.okfail("HMAC-SHA256 key added successfully")
TestTcpAo.okfail("HMAC-SHA256 algorithm stored correctly")
TestTcpAo.okfail("HMAC-SHA384 key added successfully")
TestTcpAo.okfail("HMAC-SHA384 algorithm stored correctly")
TestTcpAo.okfail("HMAC-SHA512 key added successfully")
TestTcpAo.okfail("HMAC-SHA512 algorithm stored correctly")
TestTcpAo.okfail("CMAC-AES128 key added successfully")
TestTcpAo.okfail("CMAC-AES128 algorithm stored correctly")

# Extended tests: All algorithm string parsing
TestTcpAo.okfail("Parse hmac-md5 string")
TestTcpAo.okfail("Parse hmac-sha1 string")
TestTcpAo.okfail("Parse hmac-sha224 string")
TestTcpAo.okfail("Parse hmac-sha256 string")
TestTcpAo.okfail("Parse hmac-sha384 string")
TestTcpAo.okfail("Parse hmac-sha512 string")
TestTcpAo.okfail("Parse cmac-aes128 string")
TestTcpAo.okfail("Uppercase algorithm accepted")
TestTcpAo.okfail("Mixed case algorithm accepted")
TestTcpAo.okfail("Empty string returns NONE")
TestTcpAo.okfail("Incomplete algorithm name rejected")
TestTcpAo.okfail("Non-existent algorithm rejected")

# Extended tests: All algorithm kernel names
TestTcpAo.okfail("HMAC-MD5 kernel name correct")
TestTcpAo.okfail("HMAC-SHA1 kernel name correct")
TestTcpAo.okfail("HMAC-SHA224 kernel name correct")
TestTcpAo.okfail("HMAC-SHA256 kernel name correct")
TestTcpAo.okfail("HMAC-SHA384 kernel name correct")
TestTcpAo.okfail("HMAC-SHA512 kernel name correct")
TestTcpAo.okfail("CMAC-AES128 kernel name correct")
TestTcpAo.okfail("NONE algorithm returns NULL")
TestTcpAo.okfail("MAX algorithm returns NULL")

# Extended tests: Key ID boundary values
TestTcpAo.okfail("Minimum key ID (0,0) accepted")
TestTcpAo.okfail("Key (0,0) can be found")
TestTcpAo.okfail("Maximum key ID (255,255) accepted")
TestTcpAo.okfail("Key (255,255) can be found")
TestTcpAo.okfail("Mixed key ID (0,255) accepted")
TestTcpAo.okfail("Mixed key ID (255,0) accepted")

# Extended tests: Secret length boundary values
TestTcpAo.okfail("Single char secret accepted")
TestTcpAo.okfail("Max length secret (80 chars) accepted")
TestTcpAo.okfail("Over-max secret (81 chars) rejected")

# Extended tests: Preferred key management
TestTcpAo.okfail("First preferred key added")
TestTcpAo.okfail("First key is preferred")
TestTcpAo.okfail("Second preferred key added")
TestTcpAo.okfail("Second key is preferred")
TestTcpAo.okfail("Non-preferred key added")
TestTcpAo.okfail("Third key is not preferred")
TestTcpAo.okfail("Key updated to preferred")
TestTcpAo.okfail("Updated key is now preferred")

# Extended tests: Deprecated key handling
TestTcpAo.okfail("Deprecated key added")
TestTcpAo.okfail("Key is marked deprecated")
TestTcpAo.okfail("Non-deprecated key added")
TestTcpAo.okfail("Key is not deprecated")
TestTcpAo.okfail("Key updated to deprecated")
TestTcpAo.okfail("Updated key is deprecated")
TestTcpAo.okfail("Deprecated+preferred key added")
TestTcpAo.okfail("Key has both deprecated and preferred flags")

# Extended tests: Key list operations
TestTcpAo.okfail("List key 1 added")
TestTcpAo.okfail("List key 2 added")
TestTcpAo.okfail("List key 3 added")
TestTcpAo.okfail("List key 4 added")
TestTcpAo.okfail("List key 5 added")
TestTcpAo.okfail("Key count is correct (5)")
TestTcpAo.okfail("Middle key removed")
TestTcpAo.okfail("Key count after removal is correct (4)")
TestTcpAo.okfail("Key 1 still exists")
TestTcpAo.okfail("Key 2 still exists")
TestTcpAo.okfail("Key 3 is gone")
TestTcpAo.okfail("Key 4 still exists")
TestTcpAo.okfail("Key 5 still exists")

# Extended tests: Free all keys operation
# Note: 10 batch keys are added in a loop
for i in range(10):
    TestTcpAo.okfail("Batch key added")
TestTcpAo.okfail("All 10 keys added")
TestTcpAo.okfail("PEER_FLAG_TCP_AO is set")
TestTcpAo.okfail("Key list is empty after free_all")

# Extended tests: Duplicate key handling
TestTcpAo.okfail("Original key added")
TestTcpAo.okfail("Duplicate key ID updates existing")
TestTcpAo.okfail("Only one key exists after update")
TestTcpAo.okfail("Secret was updated to new value")

# Extended tests: Algorithm change on existing key
TestTcpAo.okfail("Initial SHA256 key added")
TestTcpAo.okfail("Initial algorithm is SHA256")
TestTcpAo.okfail("Algorithm changed to SHA512")
TestTcpAo.okfail("Algorithm updated to SHA512")
TestTcpAo.okfail("Algorithm changed to CMAC-AES128")
TestTcpAo.okfail("Algorithm updated to CMAC-AES128")

# Extended tests: Special characters in secret
TestTcpAo.okfail("Alphanumeric secret accepted")
TestTcpAo.okfail("Alphanumeric secret stored correctly")
TestTcpAo.okfail("Underscore secret accepted")
TestTcpAo.okfail("Hyphen secret accepted")
TestTcpAo.okfail("Dot secret accepted")
TestTcpAo.okfail("Mixed special chars accepted")

# Extended tests: Asymmetric send/recv key IDs
TestTcpAo.okfail("Asymmetric (1,10) key added")
TestTcpAo.okfail("Asymmetric key (1,10) found")
TestTcpAo.okfail("Asymmetric key IDs stored correctly")
TestTcpAo.okfail("Asymmetric (100,200) key added")
TestTcpAo.okfail("First asymmetric key unchanged")
TestTcpAo.okfail("Second asymmetric key correct")
