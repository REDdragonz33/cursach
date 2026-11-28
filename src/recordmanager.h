#ifndef RECORDMANAGER_H
#define RECORDMANAGER_H

#include "passwordanalyzer.h"

#include <QDateTime>
#include <QVector>

struct AnalysisRecord
{
    quint32 id = 0;
    QString title;
    QString hash;
    int length = 0;
    double entropy = 0.0;
    int score = 0;
    bool dictionaryMatch = false;
    QDateTime date;
};

class RecordManager
{
public:
    explicit RecordManager(const QString& fileName);

    bool load(QString* error = nullptr);
    bool save(QString* error = nullptr) const;

    quint32 add(const QString& title, const AnalysisResult& result);
    bool updateTitle(quint32 id, const QString& title);
    bool remove(quint32 id);

    const QVector<AnalysisRecord>& records() const;
    bool findById(quint32 id, AnalysisRecord& result) const;
    bool saveWeakRecords(const QString& fileName, int maxScore = 1) const;

private:
    QString m_fileName;
    QVector<AnalysisRecord> m_records;
    quint32 m_nextId = 1;
};

#endif