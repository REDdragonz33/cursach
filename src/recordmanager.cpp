#include "recordmanager.h"

#include <QFile>
#include <QDataStream>
#include <QSaveFile>

RecordManager::RecordManager(const QString& fileName)
    : m_fileName(fileName)
{
}

bool RecordManager::load(QString* error)
{
    QFile file(m_fileName);

    if (!file.exists())
    {
        return true;
    }

    if (!file.open(QIODevice::ReadOnly))
    {
        if (error != nullptr)
        {
            *error = file.errorString();
        }
        return false;
    }

    QDataStream in(&file);
    in.setVersion(QDataStream::Qt_6_0);

    quint32 magic = 0;
    quint32 version = 0;
    quint32 count = 0;

    in >> magic >> version >> count;

    if (magic != 0x50415353 || version != 1 || count > 1000000)
    {
        if (error != nullptr)
        {
            *error = "Неверный формат файла истории.";
        }
        return false;
    }

    QVector<AnalysisRecord> loaded;
    quint32 maxId = 0;

    for (quint32 i = 0; i < count; ++i)
    {
        AnalysisRecord r;
        in >> r.id >> r.title >> r.hash >> r.length >> r.entropy
           >> r.score >> r.dictionaryMatch >> r.date;

        if (in.status() != QDataStream::Ok)
        {
            if (error != nullptr)
            {
                *error = "Ошибка чтения записи.";
            }
            return false;
        }

        loaded.push_back(r);
        maxId = qMax(maxId, r.id);
    }

    m_records = loaded;
    m_nextId = maxId + 1;

    return true;
}

bool RecordManager::save(QString* error) const
{
    QSaveFile file(m_fileName);

    if (!file.open(QIODevice::WriteOnly))
    {
        if (error != nullptr)
        {
            *error = file.errorString();
        }
        return false;
    }

    QDataStream out(&file);
    out.setVersion(QDataStream::Qt_6_0);

    out << quint32(0x50415353);
    out << quint32(1);
    out << quint32(m_records.size());

    for (const auto& r : m_records)
    {
        out << r.id << r.title << r.hash << r.length << r.entropy
            << r.score << r.dictionaryMatch << r.date;
    }

    if (out.status() != QDataStream::Ok || !file.commit())
    {
        if (error != nullptr)
        {
            *error = file.errorString();
        }
        return false;
    }

    return true;
}

quint32 RecordManager::add(const QString& title, const AnalysisResult& result)
{
    AnalysisRecord r;
    r.id = m_nextId++;
    r.title = title;
    r.hash = result.sha256;
    r.length = result.length;
    r.entropy = result.entropy;
    r.score = result.score;
    r.dictionaryMatch = result.dictionaryMatch;
    r.date = QDateTime::currentDateTime();

    m_records.push_back(r);

    return r.id;
}

bool RecordManager::updateTitle(quint32 id, const QString& title)
{
    for (auto& r : m_records)
    {
        if (r.id == id)
        {
            r.title = title;
            return true;
        }
    }

    return false;
}

bool RecordManager::remove(quint32 id)
{
    for (int i = 0; i < m_records.size(); ++i)
    {
        if (m_records[i].id == id)
        {
            m_records.removeAt(i);
            return true;
        }
    }

    return false;
}

const QVector<AnalysisRecord>& RecordManager::records() const
{
    return m_records;
}

bool RecordManager::findById(quint32 id, AnalysisRecord& result) const
{
    for (const auto& r : m_records)
    {
        if (r.id == id)
        {
            result = r;
            return true;
        }
    }

    return false;
}

bool RecordManager::saveWeakRecords(const QString& fileName, int maxScore) const
{
    QSaveFile file(fileName);

    if (!file.open(QIODevice::WriteOnly))
    {
        return false;
    }

    QDataStream out(&file);
    out.setVersion(QDataStream::Qt_6_0);

    quint32 count = 0;

    for (const auto& r : m_records)
    {
        if (r.score <= maxScore || r.dictionaryMatch)
        {
            ++count;
        }
    }

    out << quint32(0x50415353);
    out << quint32(1);
    out << count;

    for (const auto& r : m_records)
    {
        if (r.score <= maxScore || r.dictionaryMatch)
        {
            out << r.id << r.title << r.hash << r.length << r.entropy
                << r.score << r.dictionaryMatch << r.date;
        }
    }

    return out.status() == QDataStream::Ok && file.commit();
}