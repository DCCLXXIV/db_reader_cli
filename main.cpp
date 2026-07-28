#include <iostream>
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
#include "dotenv.h"

dotenv env(".env");

std::string db_host = env.get("DB_HOST");
std::string db_port = env.get("DB_PORT");
std::string db_user = env.get("DB_USER");
std::string db_pass = env.get("DB_PASS");
std::string db_name = env.get("DB_NAME");
std::string master_key = env.get("MASTER_KEY");

std::string decryptPassword(const std::string& encryptedBase64, const std::string& masterKeyHex);
CryptoPP::SecByteBlock decodeHexKey(const std::string& hex);

int main(int argc, char* argv[])
{
    try
    {
        sql::Driver* driver = sql::mariadb::get_driver_instance();
        std::unique_ptr<sql::Connection> conn(driver->connect(db_host + ":" + db_port, db_user, db_pass));

        conn->setSchema(db_name);

        std::string name;

        if (argc > 1)
        {
            name = argv[1];
            std::cout << "Searching for user with name: " << name << std::endl
                      << "-------------------------------------------------" << std::endl;
        }
        else
        {
            std::cout << "No name provided. Fetching all users." << std::endl;
        }

        std::unique_ptr<sql::Statement> stmt(conn->createStatement());

        std::string created_stmt = "SELECT us.imie, us.nazwisko, ua.login, ua.haslo "
                                   "FROM useraccounts AS ua "
                                   "JOIN users AS us ON ua.user_id = us.id";

        std::unique_ptr<sql::PreparedStatement> pstmt;

        if (argc > 1)
        {
            created_stmt += " WHERE us.imie = ?";
            pstmt.reset(conn->prepareStatement(created_stmt));

            pstmt->setString(1, name);
        }
        else
        {
            pstmt.reset(conn->prepareStatement(created_stmt));
        }

        std::unique_ptr<sql::ResultSet> res(pstmt->executeQuery());

        while (res->next())
            std::cout << res->getString("imie") << " | " << res->getString("nazwisko") << " | "
                      << res->getString("login") << " | "
                      << decryptPassword(std::string(res->getString("haslo")), master_key) << std::endl;
    }
    catch (sql::SQLException& e)
    {
        std::cerr << "Error: " << e.what() << std::endl;
    }

    return 0;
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
