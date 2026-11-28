#include "pwnedchecker.h"

#include <QCryptographicHash>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QUrl>

PwnedChecker::PwnedChecker(QObject* parent)
    : QObject(parent)
{
}

void PwnedChecker::check(const QString& password)
{
    const QByteArray sha1 = QCryptographicHash::hash(
        password.toUtf8(),
        QCryptographicHash::Sha1
    ).toHex().toUpper();

    const QString prefix = QString::fromLatin1(sha1.left(5));
    const QString suffix = QString::fromLatin1(sha1.mid(5));

    QNetworkRequest req(
        QUrl(QStringLiteral("https://api.pwnedpasswords.com/range/") + prefix)
    );

    req.setHeader(
        QNetworkRequest::UserAgentHeader,
        "PassAnalyzer-Coursework/1.0"
    );

    QNetworkReply* reply = m_manager.get(req);

    connect(reply, &QNetworkReply::finished, this, [this, reply, suffix]()
    {
        reply->deleteLater();

        if (reply->error() != QNetworkReply::NoError)
        {
            emit finished(false, -1, "Сетевая ошибка: " + reply->errorString());
            return;
        }

        const QString body = QString::fromUtf8(reply->readAll());
        const QStringList lines = body.split('\n');

        for (const QString& line : lines)
        {
            const QStringList parts = line.trimmed().split(':');

            if (parts.size() == 2 && parts[0] == suffix)
            {
                emit finished(true, parts[1].toLongLong(), QString());
                return;
            }
        }

        emit finished(false, 0, QString());
    });
}