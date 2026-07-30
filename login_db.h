#pragma once
#include <string>

extern std::string db_host;
extern std::string db_port;
extern std::string db_user;
extern std::string db_pass;
extern std::string db_name;
extern std::string master_key;

struct DB_Properties {
    std::string db_host;
    std::string db_port;
    std::string db_user;
    std::string db_pass;
    std::string db_name;
};

DB_Properties ConnectDB();
