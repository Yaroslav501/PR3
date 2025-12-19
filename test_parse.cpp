// test_parse.cpp
#include <iostream>
#include "../include/parsers/AuditdLogParser.hpp"

int main() {
    std::string line = R"(type=USER_AUTH msg=audit(1765816455.029:343): pid=10521 uid=1000 auid=1000 ses=2 subj=unconfined msg='op=PAM:authentication grantors=pam_permit,pam_cap acct="yarik" exe="/usr/bin/sudo" hostname=? addr=? terminal=/dev/pts/0 res=success' UID="yarik" AUID="yarik")";
    auto ev = AuditdLogParser::parse(line, "test-host");
    if (ev) {
        std::cout << "✅ PARSED: " << ev->toJSON().dump(2) << "\n";
    } else {
        std::cout << "❌ FAILED TO PARSE\n";
    }
    return 0;
}
