use Test::Nginx::Socket 'no_plan';

no_shuffle();
run_tests();

__DATA__
=== TEST 1: Module enabled, no XFF provided, no custom IP header
--- config
location = /t {
  address_parser on;
  echo 'test';
}
--- request
GET /t
--- error_code: 200
--- response_headers
!X-Derived-Address

=== TEST 2: Module enabled, XFF provided, one address
--- config
location = /t {
  address_parser on;
  add_header X-Derived-Address $derived_address;
  echo 'test';
}
--- request
GET /t
--- more_headers
X-Forwarded-For: 1.1.1.1
--- error_code: 200
--- response_headers
X-Derived-Address: 1.1.1.1

=== TEST 3: Module enabled, XFF provided, multiple address
--- config
location = /t {
  address_parser on;
  add_header X-Derived-Address $derived_address;
  echo 'test';
}
--- request
GET /t
--- more_headers
X-Forwarded-For: 1.1.1.1, 2.2.2.2, 3.3.3.3
--- error_code: 200
--- response_headers
X-Derived-Address: 1.1.1.1

=== TEST 4: Module enabled, XFF provided, no value
--- config
location = /t {
  address_parser on;
  if ($derived_address = '') {
    return 400;
  }
  add_header X-Derived-Address $derived_address;
  echo 'test';
}
--- request
GET /t
--- more_headers
X-Forwarded-For:
--- error_code: 400
--- response_headers
!X-Derived-Address

=== TEST 5: Module enabled, XFF provided, invalid address
--- config
location = /t {
  address_parser on;
  if ($derived_address = '') {
    return 400;
  }
  add_header X-Derived-Address $derived_address;
  echo 'test';
}
--- request
GET /t
--- more_headers
X-Forwarded-For: not an IP address
--- error_code: 400
--- response_headers
!X-Derived-Address

=== TEST 6: Module enabled, XFF provided, IPv6 address
--- config
location = /t {
  address_parser on;
  add_header X-Derived-Address $derived_address;
  echo 'test';
}
--- request
GET /t
--- more_headers
X-Forwarded-For: 2001:0db8:3c4d:0015:0000:0000:1a2f:1a2b
--- error_code: 200
--- response_headers
X-Derived-Address: 2001:0db8:3c4d:0015:0000:0000:1a2f:1a2b

=== TEST 7: Module enabled, XFF provided, IPv6 abbreviated address
--- config
location = /t {
  address_parser on;
  add_header X-Derived-Address $derived_address;
  echo 'test';
}
--- request
GET /t
--- more_headers
X-Forwarded-For: 2001:db8:3c4d:15::1a2f:1a2b
--- error_code: 200
--- response_headers
X-Derived-Address: 2001:db8:3c4d:15::1a2f:1a2b

=== TEST 8: Module enabled, custom header configured, custom header provided
--- config
location = /t {
  address_parser on;
  add_header X-Derived-Address $derived_address;
  address_parser_custom_header "X-Parser-Test-IP";
  echo 'test';
}
--- request
GET /t
--- more_headers
X-Parser-Test-IP: 1.1.1.1
--- error_code: 200
--- response_headers
X-Derived-Address: 1.1.1.1

=== TEST 9: Module enabled, custom header configured, custom header not provided
--- config
location = /t {
  address_parser on;
  address_parser_custom_header "X-Parser-Test-IP";
  if ($derived_address = '') {
    return 400;
  }
  add_header X-Derived-Address $derived_address;
  echo 'test';
}
--- request
GET /t
--- error_code: 400
--- response_headers
!X-Derived-Address

=== TEST 10: Module enabled, custom header configured, custom header address not valid
--- config
location = /t {
  address_parser on;
  address_parser_custom_header "X-Parser-Test-IP";
  if ($derived_address = '') {
    return 400;
  }
  add_header X-Derived-Address $derived_address;
  echo 'test';
}
--- request
GET /t
--- more_headers
X-Parser-Test-IP: not an IP address
--- error_code: 400
--- response_headers
!X-Derived-Address

=== TEST 11: Module enabled, custom header configured, XFF and custom header provided
--- config
location = /t {
  address_parser on;
  add_header X-Derived-Address $derived_address;
  address_parser_custom_header "X-Parser-Test-IP";
  echo 'test';
}
--- request
GET /t
--- more_headers
X-Forwarded-For: 1.1.1.1
X-Parser-Test-IP: 2.2.2.2
--- error_code: 200
--- response_headers
X-Derived-Address: 2.2.2.2

=== TEST 12: Module enabled, custom header configured, custom header one byte too long
--- config
location = /t {
  address_parser on;
  address_parser_custom_header "X-Parser-Test-IP";
  if ($derived_address = '') {
    return 400;
  }
  add_header X-Derived-Address $derived_address;
  echo 'test';
}
--- request
GET /t
--- more_headers eval
"X-Parser-Test-IP: ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255f"
--- error_code: 400
--- response_headers
!X-Derived-Address
--- error_log
is not a valid IP address

=== TEST 13: Module enabled, custom header configured, custom header very long value
--- config
location = /t {
  address_parser on;
  address_parser_custom_header "X-Parser-Test-IP";
  if ($derived_address = '') {
    return 400;
  }
  add_header X-Derived-Address $derived_address;
  echo 'test';
}
--- request
GET /t
--- more_headers eval
"X-Parser-Test-IP: " . "f" x 4000
--- error_code: 400
--- response_headers
!X-Derived-Address
--- error_log
is not a valid IP address

=== TEST 14: Module enabled, custom header configured, custom header longest address
--- config
location = /t {
  address_parser on;
  address_parser_custom_header "X-Parser-Test-IP";
  if ($derived_address = '') {
    return 400;
  }
  add_header X-Derived-Address $derived_address;
  echo 'test';
}
--- request
GET /t
--- more_headers eval
"X-Parser-Test-IP: ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255"
--- error_code: 200
--- response_headers
X-Derived-Address: ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255

=== TEST 15: Module enabled, XFF provided, one byte too long
--- config
location = /t {
  address_parser on;
  if ($derived_address = '') {
    return 400;
  }
  add_header X-Derived-Address $derived_address;
  echo 'test';
}
--- request
GET /t
--- more_headers eval
"X-Forwarded-For: ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255f"
--- error_code: 400
--- response_headers
!X-Derived-Address
--- error_log
is not a valid IP address

=== TEST 16: Module enabled, XFF provided, very long value
--- config
location = /t {
  address_parser on;
  if ($derived_address = '') {
    return 400;
  }
  add_header X-Derived-Address $derived_address;
  echo 'test';
}
--- request
GET /t
--- more_headers eval
"X-Forwarded-For: " . "f" x 4000
--- error_code: 400
--- response_headers
!X-Derived-Address
# NGINX truncates error log lines at 2048 bytes, which cuts off the end of the
# message, so match the rejected value at the start of it instead.
--- error_log eval
qr/\[error\] .*?: \*\d+ f{1000}/

=== TEST 17: Module enabled, XFF provided, longest address
--- config
location = /t {
  address_parser on;
  if ($derived_address = '') {
    return 400;
  }
  add_header X-Derived-Address $derived_address;
  echo 'test';
}
--- request
GET /t
--- more_headers eval
"X-Forwarded-For: ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255"
--- error_code: 200
--- response_headers
X-Derived-Address: ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255

=== TEST 18: Module enabled, XFF provided, short address followed by very long value
--- config
location = /t {
  address_parser on;
  if ($derived_address = '') {
    return 400;
  }
  add_header X-Derived-Address $derived_address;
  echo 'test';
}
--- request
GET /t
--- more_headers eval
"X-Forwarded-For: 1.1.1.1, " . "f" x 4000
--- error_code: 200
--- response_headers
X-Derived-Address: 1.1.1.1

=== TEST 19: Module enabled, custom header configured, prefix of header name provided
--- config
location = /t {
  address_parser on;
  address_parser_custom_header "X-Parser-Test-IP";
  if ($derived_address = '') {
    return 400;
  }
  add_header X-Derived-Address $derived_address;
  echo 'test';
}
--- request
GET /t
--- more_headers
X-Parser: 1.1.1.1
--- error_code: 400
--- response_headers
!X-Derived-Address
--- error_log
Header X-Parser-Test-IP not present in request

=== TEST 20: Module enabled, custom header configured, single character prefix of header name provided
--- config
location = /t {
  address_parser on;
  address_parser_custom_header "X-Parser-Test-IP";
  if ($derived_address = '') {
    return 400;
  }
  add_header X-Derived-Address $derived_address;
  echo 'test';
}
--- request
GET /t
--- more_headers
X: 1.1.1.1
--- error_code: 400
--- response_headers
!X-Derived-Address
--- error_log
Header X-Parser-Test-IP not present in request

=== TEST 21: Module enabled, custom header configured, header name in different case
--- config
location = /t {
  address_parser on;
  address_parser_custom_header "X-Parser-Test-IP";
  add_header X-Derived-Address $derived_address;
  echo 'test';
}
--- request
GET /t
--- more_headers
x-PARSER-test-ip: 1.1.1.1
--- error_code: 200
--- response_headers
X-Derived-Address: 1.1.1.1

=== TEST 22: Module enabled, custom header configured, prefix of header name before custom header
--- config
location = /t {
  address_parser on;
  address_parser_custom_header "X-Parser-Test-IP";
  add_header X-Derived-Address $derived_address;
  echo 'test';
}
--- request
GET /t
--- more_headers
X-Parser: 1.1.1.1
X-Parser-Test-IP: 2.2.2.2
--- error_code: 200
--- response_headers
X-Derived-Address: 2.2.2.2

=== TEST 23: Module enabled, custom header configured, invalid prefix of header name before custom header
--- config
location = /t {
  address_parser on;
  address_parser_custom_header "X-Parser-Test-IP";
  add_header X-Derived-Address $derived_address;
  echo 'test';
}
--- request
GET /t
--- more_headers
X-Parser: not an IP address
X-Parser-Test-IP: 2.2.2.2
--- error_code: 200
--- response_headers
X-Derived-Address: 2.2.2.2

=== TEST 24: Module enabled, custom header configured, longer header name provided
--- config
location = /t {
  address_parser on;
  address_parser_custom_header "X-Parser-Test-IP";
  if ($derived_address = '') {
    return 400;
  }
  add_header X-Derived-Address $derived_address;
  echo 'test';
}
--- request
GET /t
--- more_headers
X-Parser-Test-IP-Extra: 1.1.1.1
--- error_code: 400
--- response_headers
!X-Derived-Address
