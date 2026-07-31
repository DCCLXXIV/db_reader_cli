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
#include <sys/ioctl.h>

#include "login_db.h"
#include "dotenv.h"
#include "tabular.h"

std::string decryptPassword(const std::string& encryptedBase64, const std::string& masterKeyHex);
CryptoPP::SecByteBlock decodeHexKey(const std::string& hex);
int getTerminalWidth();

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

        bool continue_search = true;

        while (continue_search)
        {
            std::string phrase;

            std::cout << "> ";
            std::cin >> phrase;
            std::cout << std::endl;

            if (phrase == "\\q")
            {
                continue_search = false;
                break;
            }

            std::string created_stmt = "SELECT us.imie, "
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
            table.addRow({"Imię", "Nazwisko", "Login", "Hasło", "Opis", "Platforma"});

            while (res->next())
            {
                table.addRow({std::string(res->getString("imie")),
                              std::string(res->getString("nazwisko")),
                              std::string(res->getString("login")),
                              decryptPassword(std::string(res->getString("haslo")), master_key),
                              std::string(res->getString("opis")),
                              std::string(res->getString("platform"))});
            }

            //     std::cout << ((res->getString("imie").empty() ? "NULL" : (res->getString("imie").c_str()))) << " | "
            //               << ((res->getString("nazwisko").empty() ? "NULL" : (res->getString("nazwisko").c_str())))
            //               << " | " << res->getString("login").c_str() << " | "
            //               << decryptPassword(res->getString("haslo").c_str(), master_key) << " | "
            //               << res->getString("opis").c_str() << " | " << res->getString("platform").c_str() <<
            //               std::endl;

            tabular::render(table.str() + "\n", stdout);

            std::cout << std::endl;
        }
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

int getTerminalWidth()
{
    struct winsize w;
    ioctl(STDOUT_FILENO, TIOCGWINSZ, &w);
    return w.ws_col;
}
