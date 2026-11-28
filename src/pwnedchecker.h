#ifndef PWNEDCHECKER_H
#define PWNEDCHECKER_H

#include <QObject>
#include <QNetworkAccessManager>

class PwnedChecker : public QObject
{
    Q_OBJECT

public:
    explicit PwnedChecker(QObject* parent = nullptr);
    void check(const QString& password);

signals:
    void finished(bool pwned, qint64 breachCount, const QString& error);

private:
    QNetworkAccessManager m_manager;
};

#endif