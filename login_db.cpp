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

DB_Properties ConnectDB()
{
    std::cout << "Master key should be stored in a .env file" << std::endl;

    std::cout << "Type database properties" << std::endl;
    std::cout << "Host: ";
    std::string db_host;
    std::cin >> db_host;

    std::cout << "Port: ";
    std::string db_port;
    std::cin >> db_port;

    std::cout << "User: ";
    std::string db_user;
    std::cin >> db_user;

    std::cout << "Password: ";
    std::string db_pass;
    std::cin >> db_pass;

    std::cout << "Database name: ";
    std::string db_name;
    std::cin >> db_name;

    return DB_Properties{db_host, db_port, db_user, db_pass, db_name};
}
