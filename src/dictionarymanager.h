#ifndef DICTIONARYMANAGER_H
#define DICTIONARYMANAGER_H

#include <QSet>
#include <QString>

class DictionaryManager
{
public:
    bool loadFromFile(const QString& fileName, QString* error = nullptr);
    bool contains(const QString& phrase) const;
    int size() const;
    QString sourceFile() const;

private:
    QSet<QString> m_words;
    QString m_sourceFile;
};

#endif
