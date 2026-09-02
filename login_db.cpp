#include <iostream>

#include <mariadb/conncpp.hpp>

#include "dotenv.h"
#include "login_db.h"

dotenv env(".env");

std::string db_host = env.get("DB_HOST");
std::string db_port = env.get("DB_PORT");
std::string db_user = env.get("DB_USER");
std::string db_pass = env.get("DB_PASS");
std::string db_name = env.get("DB_NAME");
std::string master_key = env.get("MASTER_KEY");
