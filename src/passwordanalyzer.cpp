#include "passwordanalyzer.h"

#include <QCryptographicHash>
#include <QtMath>

AnalysisResult PasswordAnalyzer::analyze(const QString& phrase, bool dictionaryMatch) const
{
    AnalysisResult result;
    result.length = phrase.size();
    result.dictionaryMatch = dictionaryMatch;
    result.sha256 = QString::fromLatin1(
        QCryptographicHash::hash(phrase.toUtf8(), QCryptographicHash::Sha256).toHex());

    if (phrase.isEmpty()) {
        result.verdict = "Парольная фраза не введена";
        result.recommendations << "Введите парольную фразу для анализа.";
        return result;
    }

    bool lower = false, upper = false, digit = false, symbol = false, space = false;
    for (QChar ch : phrase) {
        if (ch.isLower()) lower = true;
        else if (ch.isUpper()) upper = true;
        else if (ch.isDigit()) digit = true;
        else if (ch.isSpace()) space = true;
        else symbol = true;
    }

    if (lower) result.alphabetSize += 26;
    if (upper) result.alphabetSize += 26;
    if (digit) result.alphabetSize += 10;
    if (symbol) result.alphabetSize += 33;
    if (space) result.alphabetSize += 1;

    // Энтропийная оценка предполагает независимый равномерный выбор символов.
    // Реальная стойкость может быть ниже из-за слов и предсказуемых шаблонов.
    result.entropy = result.length * qLn(qMax(1, result.alphabetSize)) / qLn(2.0);

    bool repeated = true;
    for (int i = 1; i < phrase.size(); ++i)
        if (phrase[i] != phrase[0]) { repeated = false; break; }

    QString lowerPhrase = phrase.toLower();
    bool sequence = lowerPhrase.contains("123") || lowerPhrase.contains("qwerty")
                 || lowerPhrase.contains("abcdef") || lowerPhrase.contains("password");

    if (dictionaryMatch) {
        result.recommendations << "Фраза полностью совпадает со словарной записью.";
    }
    if (repeated)
        result.recommendations << "Не используйте повторение одного символа.";
    if (sequence)
        result.recommendations << "Избегайте последовательностей и шаблонов клавиатуры.";
    if (result.length < 12)
        result.recommendations << "Увеличьте длину парольной фразы минимум до 12 символов.";
    if (!(lower && upper && digit && symbol))
        result.recommendations << "Используйте сочетание разных типов символов либо несколько случайных слов.";
    if (result.recommendations.isEmpty())
        result.recommendations << "Явных простых шаблонов не обнаружено. Используйте уникальную фразу.";

    int score = 0;
    if (result.entropy >= 28) score = 1;
    if (result.entropy >= 40) score = 2;
    if (result.entropy >= 60) score = 3;
    if (result.entropy >= 80) score = 4;
    if (dictionaryMatch || repeated || sequence) score = qMin(score, 1);
    if (result.length < 8) score = 0;
    result.score = score;

    const QString levels[] = {"Очень слабая", "Слабая", "Средняя", "Хорошая", "Очень сильная"};
    result.verdict = levels[score];
    return result;
}
