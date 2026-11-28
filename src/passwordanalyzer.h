#ifndef PASSWORDANALYZER_H
#define PASSWORDANALYZER_H

#include <QString>
#include <QStringList>

struct AnalysisResult
{
    int length = 0;
    int alphabetSize = 0;
    double entropy = 0.0;
    int score = 0;                 // 0 - очень слабый, 4 - очень сильный
    bool dictionaryMatch = false;
    QString sha256;
    QString verdict;
    QStringList recommendations;
};

class PasswordAnalyzer
{
public:
    AnalysisResult analyze(const QString& phrase, bool dictionaryMatch) const;

private:
    static QString humanTime(long double seconds);
};

#endif