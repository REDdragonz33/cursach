#include "authmanager.h"

#include <QFile>
#include <QDataStream>
#include <QRandomGenerator>

#include <openssl/evp.h>

AuthManager::AuthManager(const QString& fileName)
    : m_fileName(fileName)
{
    QFile file(m_fileName);

    if (file.open(QIODevice::ReadOnly))
    {
        QDataStream in(&file);
        in >> m_salt >> m_hash;
    }
}

bool AuthManager::isConfigured() const
{
    return m_salt.size() == 16 && m_hash.size() == 32;
}

QByteArray AuthManager::derive(const QString& password, const QByteArray& salt) const
{
    QByteArray result(32, 0);
    QByteArray input = password.toUtf8();

    int rc = PKCS5_PBKDF2_HMAC(
        input.constData(),
        input.size(),
        reinterpret_cast<const unsigned char*>(salt.constData()),
        salt.size(),
        600000,
        EVP_sha256(),
        result.size(),
        reinterpret_cast<unsigned char*>(result.data())
    );

    if (rc != 1)
    {
        return QByteArray();
    }

    return result;
}

bool AuthManager::createPassword(const QString& password)
{
    m_salt.resize(16);

    for (int i = 0; i < m_salt.size(); ++i)
    {
        m_salt[i] = char(QRandomGenerator::system()->generate() & 0xff);
    }

    m_hash = derive(password, m_salt);

    if (m_hash.isEmpty())
    {
        return false;
    }

    QFile file(m_fileName);

    if (!file.open(QIODevice::WriteOnly))
    {
        return false;
    }

    QDataStream out(&file);
    out << m_salt << m_hash;

    return out.status() == QDataStream::Ok;
}

bool AuthManager::verifyPassword(const QString& password) const
{
    if (!isConfigured())
    {
        return false;
    }

    return derive(password, m_salt) == m_hash;
}