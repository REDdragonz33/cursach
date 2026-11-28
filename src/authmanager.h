#ifndef AUTHMANAGER_H
#define AUTHMANAGER_H

#include <QString>
#include <QByteArray>

class AuthManager
{
public:
    explicit AuthManager(const QString& fileName);

    bool isConfigured() const;
    bool createPassword(const QString& password);
    bool verifyPassword(const QString& password) const;

private:
    QString m_fileName;
    QByteArray derive(const QString& password, const QByteArray& salt) const;

    QByteArray m_salt;
    QByteArray m_hash;
};

#endif