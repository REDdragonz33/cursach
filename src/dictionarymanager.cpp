#include "dictionarymanager.h"

#include <QFile>
#include <QTextStream>
#include <QRegularExpression>
#include <QStringConverter>

bool DictionaryManager::loadFromFile(const QString& fileName, QString* error)
{
    QFile file(fileName);

    if (!file.open(QIODevice::ReadOnly | QIODevice::Text))
    {
        if (error != nullptr)
        {
            *error = file.errorString();
        }
        return false;
    }

    QSet<QString> newWords;
    QTextStream in(&file);
    in.setEncoding(QStringConverter::Utf8);

    while (!in.atEnd())
    {
        QString word = in.readLine().trimmed().toLower();

        if (!word.isEmpty())
        {
            newWords.insert(word);
        }
    }

    m_words.swap(newWords);
    m_sourceFile = fileName;

    return true;
}

bool DictionaryManager::contains(const QString& phrase) const
{
    QString normalized = phrase.trimmed().toLower();

    if (m_words.contains(normalized))
    {
        return true;
    }

    // Дополнительно проверяем отдельные слова внутри парольной фразы.
    // Исправлена опечатка: должно быть \\p{L}\\p{N} (Unicode-свойства)
    const QStringList parts = normalized.split(
        QRegularExpression("[^\\p{L}\\p{N}]+"),
        Qt::SkipEmptyParts
    );

    for (const QString& part : parts)
    {
        if (part.size() >= 4 && m_words.contains(part))
        {
            return true;
        }
    }

    return false;
}

int DictionaryManager::size() const
{
    return m_words.size();
}

QString DictionaryManager::sourceFile() const
{
    return m_sourceFile;
}