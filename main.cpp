#include <iostream>
#include <optional>
#include <string>
#include <memory>
#include <termios.h>
#include <unistd.h>
#include <mariadb/conncpp.hpp>
#include <cryptopp/gcm.h>
#include <cryptopp/aes.h>
#include <cryptopp/filters.h>
#include <cryptopp/base64.h>
#include <cryptopp/hex.h>
#include <cryptopp/osrng.h>
#include <cryptopp/secblock.h>
#include <sys/ioctl.h>

#include "dotenv.h"
#include "tabular.h"

struct DB_Properties {
    std::string db_host;
    std::string db_port;
    std::string db_user;
    std::string db_pass;
    std::string db_name;
};

DB_Properties ConnectDB();
std::string decryptPassword(const std::string& encryptedBase64, const std::string& masterKeyHex);
std::string encryptPassword(const std::string& password, const std::string& masterKeyHex);
CryptoPP::SecByteBlock decodeHexKey(const std::string& hex);
int getTerminalWidth();
void waitForEnter();
std::optional<std::string> getOptInput(const std::string& prompt);
std::string getReqInput(const std::string& prompt);
void showAllPaswords(std::unique_ptr<sql::Connection>& conn, std::string& master_key);
void showPasswordsWithSearch(std::unique_ptr<sql::Connection>& conn, std::string& master_key);
void listAllUsers(std::unique_ptr<sql::Connection>& conn, std::string& master_key);
void listUsersWithSearch(std::unique_ptr<sql::Connection>& conn, std::string& master_key);
void addUser(std::unique_ptr<sql::Connection>& conn, std::string& master_key);
void addUserAccount(std::unique_ptr<sql::Connection>& conn, std::string& master_key);
void menu(std::unique_ptr<sql::Connection>& conn, std::string& master_key);
void addMenu(std::unique_ptr<sql::Connection>& conn, std::string& master_key);
void searchMenu(std::unique_ptr<sql::Connection>& conn, std::string& master_key);
void listMenu(std::unique_ptr<sql::Connection>& conn, std::string& master_key);

bool loop = true;

int main(int argc, char* argv[])
{
    dotenv env(".env");
    std::string master_key = env.get("MASTER_KEY");

    DB_Properties db_props;
    if (argc > 1 && std::string(argv[1]) == "--env")
    {
        db_props.db_host = env.get("DB_HOST");
        db_props.db_port = env.get("DB_PORT");
        db_props.db_user = env.get("DB_USER");
        db_props.db_pass = env.get("DB_PASS");
        db_props.db_name = env.get("DB_NAME");
    }
    else
    {
        db_props = ConnectDB();
    }

    try
    {
        sql::Driver* driver = sql::mariadb::get_driver_instance();
        std::unique_ptr<sql::Connection> conn(
            driver->connect(db_props.db_host + ":" + db_props.db_port, db_props.db_user, db_props.db_pass));

        conn->setSchema(db_props.db_name);

        system("clear");

        while (loop)
            menu(conn, master_key);
    }
    catch (sql::SQLException& e)
    {
        std::cerr << "Error: " << e.what() << std::endl;
    }

    waitForEnter();

    system("clear");
    std::cout << "Bye!" << std::endl;

    return 0;
}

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

CryptoPP::SecByteBlock decodeHexKey(const std::string& hex)
{
    CryptoPP::SecByteBlock key(32);
    CryptoPP::StringSource(hex, true, new CryptoPP::HexDecoder(new CryptoPP::ArraySink(key, key.size())));

    return key;
}

std::string decryptPassword(const std::string& encryptedBase64, const std::string& masterKeyHex)
{
    auto key = decodeHexKey(masterKeyHex);

    std::string decoded;

    CryptoPP::StringSource(encryptedBase64, true, new CryptoPP::Base64Decoder(new CryptoPP::StringSink(decoded)));

    const size_t nonceSize = 12;
    const size_t tagSize = 16;

    CryptoPP::GCM<CryptoPP::AES>::Decryption decryptor;
    decryptor.SetKeyWithIV(key, key.size(), (const CryptoPP::byte*)decoded.data(), nonceSize);

    std::string cipherTextAndTag(decoded.begin() + nonceSize, decoded.end());
    std::string recovered;

    CryptoPP::AuthenticatedDecryptionFilter filter(decryptor, new CryptoPP::StringSink(recovered));
    filter.Put((const CryptoPP::byte*)cipherTextAndTag.data(), cipherTextAndTag.size());
    filter.MessageEnd();

    return recovered;
}

void waitForEnter()
{
    std::cout << "\nPress Enter to continue...";
    std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');
    std::cin.get();
}

std::optional<std::string> getOptInput(const std::string& prompt)
{
    std::cout << "Enter " << prompt + ": ";
    std::string input;
    std::getline(std::cin, input);

    if (input.empty())
        return std::nullopt;

    return input;
}

std::string getReqInput(const std::string& prompt)
{
    std::cout << "Enter " << prompt + ": ";
    std::string input;
    std::getline(std::cin, input);

    while (input.empty())
    {
        std::cout << prompt + " cannot be empty. Please try again: ";
        std::getline(std::cin, input);
    }

    return input;
}

std::string encryptPassword(const std::string& password, const std::string& masterKeyHex)
{
    auto key = decodeHexKey(masterKeyHex);

    CryptoPP::AutoSeededRandomPool prng;

    const size_t nonceSize = 12;
    CryptoPP::SecByteBlock nonce(nonceSize);
    prng.GenerateBlock(nonce, nonce.size());

    CryptoPP::GCM<CryptoPP::AES>::Encryption encryptor;
    encryptor.SetKeyWithIV(key, key.size(), nonce, nonce.size());

    std::string cipherText;
    CryptoPP::AuthenticatedEncryptionFilter filter(encryptor, new CryptoPP::StringSink(cipherText));
    filter.Put((const CryptoPP::byte*)password.data(), password.size());
    filter.MessageEnd();

    std::string combined(nonce.begin(), nonce.end());
    combined += cipherText;

    std::string encoded;
    CryptoPP::StringSource(combined, true, new CryptoPP::Base64Encoder(new CryptoPP::StringSink(encoded)));

    return encoded;
}

int getTerminalWidth()
{
    struct winsize w;
    ioctl(STDOUT_FILENO, TIOCGWINSZ, &w);
    return w.ws_col;
}

void showAllPaswords(std::unique_ptr<sql::Connection>& conn, std::string& master_key)
{
    std::string created_stmt = "SELECT ua.id, "
                               "       us.imie, "
                               "       us.nazwisko, "
                               "       ua.login, "
                               "       ua.haslo, "
                               "       ua.opis, "
                               "       p.nazwa AS platform "
                               "FROM useraccounts AS ua "
                               "LEFT JOIN users AS us ON ua.user_id = us.id "
                               "JOIN platforms AS p ON ua.platform_id = p.id";

    std::unique_ptr<sql::PreparedStatement> pstmt(conn->prepareStatement(created_stmt));

    std::unique_ptr<sql::ResultSet> res(pstmt->executeQuery());

    tabular::Table table;
    table.config().width(getTerminalWidth());
    table.addRow({"ID", "Imię", "Nazwisko", "Login", "Hasło", "Opis", "Platforma"});

    while (res->next())
    {
        table.addRow({std::to_string(res->getInt("id")),
                      std::string(res->getString("imie")),
                      std::string(res->getString("nazwisko")),
                      std::string(res->getString("login")),
                      decryptPassword(std::string(res->getString("haslo")), master_key),
                      std::string(res->getString("opis")),
                      std::string(res->getString("platform"))});
    }

    tabular::render(table.str() + "\n", stdout);
}

void showPasswordsWithSearch(std::unique_ptr<sql::Connection>& conn, std::string& master_key)
{
    std::string phrase;

    std::cout << "> ";
    std::cin >> phrase;
    std::cout << std::endl;

    if (phrase == "\\q")
    {
        loop = false;
        return;
    }

    std::string created_stmt = "SELECT ua.id, "
                               "       us.imie, "
                               "       us.nazwisko, "
                               "       ua.login, "
                               "       ua.haslo, "
                               "       ua.opis, "
                               "       p.nazwa AS platform "
                               "FROM useraccounts AS ua "
                               "LEFT JOIN users AS us ON ua.user_id = us.id "
                               "JOIN platforms AS p ON ua.platform_id = p.id";

    created_stmt += " WHERE us.imie LIKE ? "
                    " OR us.nazwisko LIKE ? "
                    " OR ua.login LIKE ? "
                    " OR ua.opis LIKE ? "
                    " OR p.nazwa LIKE ?";

    std::unique_ptr<sql::PreparedStatement> pstmt(conn->prepareStatement(created_stmt));

    std::string search = "%" + phrase + "%";

    pstmt->setString(1, search);
    pstmt->setString(2, search);
    pstmt->setString(3, search);
    pstmt->setString(4, search);
    pstmt->setString(5, search);

    std::unique_ptr<sql::ResultSet> res(pstmt->executeQuery());

    tabular::Table table;
    table.config().width(getTerminalWidth());
    table.addRow({"ID", "Imię", "Nazwisko", "Login", "Hasło", "Opis", "Platforma"});

    while (res->next())
    {
        table.addRow({std::to_string(res->getInt("id")),
                      std::string(res->getString("imie")),
                      std::string(res->getString("nazwisko")),
                      std::string(res->getString("login")),
                      decryptPassword(std::string(res->getString("haslo")), master_key),
                      std::string(res->getString("opis")),
                      std::string(res->getString("platform"))});
    }

    tabular::render(table.str() + "\n", stdout);

    std::cout << std::endl;
}

void listAllUsers(std::unique_ptr<sql::Connection>& conn, std::string& master_key)
{
    std::string created_stmt = "SELECT id, "
                               "       imie, "
                               "       nazwisko, "
                               "       login, "
                               "       pass "
                               "FROM users";

    std::unique_ptr<sql::PreparedStatement> pstmt(conn->prepareStatement(created_stmt));

    std::unique_ptr<sql::ResultSet> res(pstmt->executeQuery());

    tabular::Table table;
    table.config().width(getTerminalWidth());
    table.addRow({"Id", "Imię", "Nazwisko", "Login", "Hasło"});

    while (res->next())
    {
        table.addRow({std::to_string(res->getInt("id")),
                      std::string(res->getString("imie")),
                      std::string(res->getString("nazwisko")),
                      std::string(res->getString("login")),
                      std::string(res->getString("pass"))});
    }

    tabular::render(table.str() + "\n", stdout);

    std::cout << std::endl;
}

void listUsersWithSearch(std::unique_ptr<sql::Connection>& conn, std::string& master_key)
{
    std::string phrase;

    std::cout << "> ";
    std::cin >> phrase;
    std::cout << std::endl;

    if (phrase == "\\q")
    {
        loop = false;
        return;
    }

    std::string created_stmt = "SELECT id, "
                               "       imie, "
                               "       nazwisko, "
                               "       login, "
                               "       pass "
                               "FROM users";

    created_stmt += " WHERE imie LIKE ? "
                    " OR nazwisko LIKE ? "
                    " OR login LIKE ? "
                    " OR pass LIKE ?";

    std::unique_ptr<sql::PreparedStatement> pstmt(conn->prepareStatement(created_stmt));

    std::string search = "%" + phrase + "%";

    pstmt->setString(1, search);
    pstmt->setString(2, search);
    pstmt->setString(3, search);
    pstmt->setString(4, search);

    std::unique_ptr<sql::ResultSet> res(pstmt->executeQuery());

    tabular::Table table;
    table.config().width(getTerminalWidth());
    table.addRow({"Id", "Imię", "Nazwisko", "Login", "Hasło"});

    while (res->next())
    {
        table.addRow({std::to_string(res->getInt("id")),
                      std::string(res->getString("imie")),
                      std::string(res->getString("nazwisko")),
                      std::string(res->getString("login")),
                      std::string(res->getString("pass"))});
    }

    tabular::render(table.str() + "\n", stdout);

    std::cout << std::endl;
}

void addUser(std::unique_ptr<sql::Connection>& conn, std::string& master_key)
{
    std::string imie, nazwisko, login, pass;

    std::cin.clear();
    if (std::cin.peek() == '\n')
        std::cin.get();

    imie = getReqInput("First Name");
    nazwisko = getReqInput("Last Name");
    login = getOptInput("Login").value_or("");
    pass = getOptInput("Password").value_or("");

    std::cout << "Are you sure you want to add this user? (y/n): ";
    char confirmation;
    std::cin >> confirmation;
    if (confirmation != 'y' && confirmation != 'Y')
    {
        std::cout << "Operation cancelled.\n";
        return;
    }

    try
    {
        std::string insert_query = "INSERT INTO users (imie, nazwisko, login, pass) VALUES (?, ?, ?, ?)";

        std::unique_ptr<sql::PreparedStatement> insert_stmt(conn->prepareStatement(insert_query));
        insert_stmt->setString(1, imie);
        insert_stmt->setString(2, nazwisko);
        insert_stmt->setString(3, login);
        insert_stmt->setString(4, pass);

        int affected = insert_stmt->executeUpdate();

        std::cout << "Added: " << affected << " records" << std::endl;
    }
    catch (sql::SQLException& e)
    {
        std::cerr << "SQL Error: " << e.what() << '\n';
        std::cerr << "Error code: " << e.getErrorCode() << '\n';
        std::cerr << "SQLState: " << e.getSQLState() << '\n';
    }
    catch (const std::exception& e)
    {
        std::cerr << "C++ Error: " << e.what() << '\n';
    }
}

void addUserAccount(std::unique_ptr<sql::Connection>& conn, std::string& master_key)
{
    std::string user_id, platform_id, login, opis, haslo;

    std::cin.clear();
    if (std::cin.peek() == '\n')
        std::cin.get();

    std::string users_query = "SELECT id, imie, nazwisko FROM users";
    std::string platforms_query = "SELECT id, nazwa FROM platforms";

    std::unique_ptr<sql::PreparedStatement> users_stmt(conn->prepareStatement(users_query));
    std::unique_ptr<sql::ResultSet> users_res(users_stmt->executeQuery());

    std::cout << "Available Users:\n";

    while (users_res->next())
    {
        std::cout << users_res->getInt("id") << ": " << users_res->getString("imie") << " "
                  << users_res->getString("nazwisko") << "\n";
    }

    user_id = getOptInput("user_id").value_or("");

    std::unique_ptr<sql::PreparedStatement> platforms_stmt(conn->prepareStatement(platforms_query));
    std::unique_ptr<sql::ResultSet> platforms_res(platforms_stmt->executeQuery());

    std::cout << "Available Platforms:\n";

    while (platforms_res->next())
        std::cout << platforms_res->getInt("id") << ": " << platforms_res->getString("nazwa") << "\n";

    platform_id = getReqInput("platform_id");
    login = getReqInput("login");
    opis = getOptInput("description").value_or("");
    haslo = getReqInput("password");

    haslo = encryptPassword(haslo, master_key);

    std::cout << haslo;

    std::cout << "Are you sure you want to add this user account? (y/n): ";
    char confirmation;
    std::cin >> confirmation;
    if (confirmation != 'y' && confirmation != 'Y')
    {
        std::cout << "Operation cancelled.\n";
        return;
    }

    try
    {
        std::string insert_query = "INSERT INTO useraccounts "
                                   "(user_id, platform_id, login, opis, haslo) "
                                   "VALUES (?, ?, ?, ?, ?)";

        std::unique_ptr<sql::PreparedStatement> insert_stmt(conn->prepareStatement(insert_query));

        if (user_id.empty())
            insert_stmt->setNull(1, sql::DataType::INTEGER);
        else
            insert_stmt->setInt(1, std::stoi(user_id));

        insert_stmt->setInt(2, std::stoi(platform_id));
        insert_stmt->setString(3, login);
        insert_stmt->setString(4, opis);
        insert_stmt->setString(5, haslo);

        int affected = insert_stmt->executeUpdate();

        std::cout << "Added: " << affected << " records" << std::endl;
    }
    catch (sql::SQLException& e)
    {
        std::cerr << "SQL Error: " << e.what() << '\n';
        std::cerr << "Error code: " << e.getErrorCode() << '\n';
        std::cerr << "SQLState: " << e.getSQLState() << '\n';
    }
    catch (const std::exception& e)
    {
        std::cerr << "C++ Error: " << e.what() << '\n';
    }
}

void addMenu(std::unique_ptr<sql::Connection>& conn, std::string& master_key)
{
    system("clear");

    std::cout << "Add Menu:\n";
    std::cout << "1. Add User\n";
    std::cout << "2. Add User Account\n";
    std::cout << "3. Back to Main Menu\n";
    std::cout << "> ";

    std::string choice;
    std::cin >> choice;

    switch (choice[0])
    {
        case '1':
            addUser(conn, master_key);
            break;
        case '2':
            addUserAccount(conn, master_key);
            break;
        case '3':
            return;
        default:
            std::cout << "Invalid choice. Please try again." << std::endl;
            break;
    }

    waitForEnter();
}

void searchMenu(std::unique_ptr<sql::Connection>& conn, std::string& master_key)
{
    system("clear");

    std::cout << "Search Menu:\n";
    std::cout << "1. Search Passwords\n";
    std::cout << "2. Search Users\n";
    std::cout << "3. Back to Main Menu\n";
    std::cout << "> ";

    std::string choice;
    std::cin >> choice;

    switch (choice[0])
    {
        case '1':
            showPasswordsWithSearch(conn, master_key);
            break;
        case '2':
            listUsersWithSearch(conn, master_key);
            break;
        case '3':
            return;
        default:
            std::cout << "Invalid choice. Please try again." << std::endl;
            break;
    }

    waitForEnter();
}

void listMenu(std::unique_ptr<sql::Connection>& conn, std::string& master_key)
{
    system("clear");

    std::cout << "List Menu:\n";
    std::cout << "1. List All Users\n";
    std::cout << "2. List Users with Search\n";
    std::cout << "3. Back to Main Menu\n";
    std::cout << "> ";

    std::string choice;
    std::cin >> choice;

    switch (choice[0])
    {
        case '1':
            listAllUsers(conn, master_key);
            break;
        case '2':
            listUsersWithSearch(conn, master_key);
            break;
        case '3':
            return;
        default:
            std::cout << "Invalid choice. Please try again." << std::endl;
            break;
    }

    waitForEnter();
}

void menu(std::unique_ptr<sql::Connection>& conn, std::string& master_key)
{
    system("clear");

    std::cout << "Menu:\n";
    std::cout << "1. Add\n";
    std::cout << "2. Search\n";
    std::cout << "3. List\n";
    std::cout << "4. Exit\n";
    std::cout << "> ";

    int choice;
    std::cin >> choice;
    std::cout << std::endl;

    switch (choice)
    {
        case 1:
            addMenu(conn, master_key);
            break;
        case 2:
            searchMenu(conn, master_key);
            break;
        case 3:
            listMenu(conn, master_key);
            break;
        case 4:
            loop = false;
            break;
        default:
            std::cout << "Invalid choice. Please try again." << std::endl;
            break;
    }
}
