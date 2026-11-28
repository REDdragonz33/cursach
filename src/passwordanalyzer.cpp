#include "passwordanalyzer.h"

#include <QCryptographicHash>
#include <QtMath>

#include <algorithm>
#include <cmath>

AnalysisResult PasswordAnalyzer::analyze(const QString& phrase, bool dictionaryMatch) const
{
    AnalysisResult result;
    result.length = phrase.size();
    result.dictionaryMatch = dictionaryMatch;
    result.sha256 = QString::fromLatin1(
        QCryptographicHash::hash(phrase.toUtf8(), QCryptographicHash::Sha256).toHex()
    );

    if (phrase.isEmpty())
    {
        result.verdict = "Парольная фраза не введена";
        result.recommendations << "Введите парольную фразу для анализа.";
        return result;
    }

    bool lower = false;
    bool upper = false;
    bool digit = false;
    bool symbol = false;
    bool space = false;

    for (const QChar& ch : phrase)
    {
        if (ch.isLower())
        {
            lower = true;
        }
        else if (ch.isUpper())
        {
            upper = true;
        }
        else if (ch.isDigit())
        {
            digit = true;
        }
        else if (ch.isSpace())
        {
            space = true;
        }
        else
        {
            symbol = true;
        }
    }

    if (lower)
    {
        result.alphabetSize += 26;
    }
    if (upper)
    {
        result.alphabetSize += 26;
    }
    if (digit)
    {
        result.alphabetSize += 10;
    }
    if (symbol)
    {
        result.alphabetSize += 33;
    }
    if (space)
    {
        result.alphabetSize += 1;
    }

    // Энтропийная оценка предполагает независимый равномерный выбор символов.
    // Реальная стойкость может быть ниже из-за слов и предсказуемых шаблонов.
    result.entropy = result.length * qLn(qMax(1, result.alphabetSize)) / qLn(2.0);

    // Проверка на повторение одного символа
    bool repeated = true;
    for (int i = 1; i < phrase.size(); ++i)
    {
        if (phrase[i] != phrase[0])
        {
            repeated = false;
            break;
        }
    }

    // Проверка на последовательности и шаблоны
    QString lowerPhrase = phrase.toLower();
    bool sequence = lowerPhrase.contains("123")
                 || lowerPhrase.contains("qwerty")
                 || lowerPhrase.contains("abcdef")
                 || lowerPhrase.contains("password");

    // Формирование рекомендаций
    if (dictionaryMatch)
    {
        result.recommendations << "Фраза полностью совпадает со словарной записью.";
    }

    if (repeated)
    {
        result.recommendations << "Не используйте повторение одного символа.";
    }

    if (sequence)
    {
        result.recommendations << "Избегайте последовательностей и шаблонов клавиатуры.";
    }

    if (result.length < 12)
    {
        result.recommendations << "Увеличьте длину парольной фразы минимум до 12 символов.";
    }

    if (!(lower && upper && digit && symbol))
    {
        result.recommendations << "Используйте сочетание разных типов символов либо несколько случайных слов.";
    }

    if (result.recommendations.isEmpty())
    {
        result.recommendations << "Явных простых шаблонов не обнаружено. Используйте уникальную фразу.";
    }

    // Расчёт оценки
    int score = 0;

    if (result.entropy >= 28)
    {
        score = 1;
    }
    if (result.entropy >= 40)
    {
        score = 2;
    }
    if (result.entropy >= 60)
    {
        score = 3;
    }
    if (result.entropy >= 80)
    {
        score = 4;
    }

    if (dictionaryMatch || repeated || sequence)
    {
        score = qMin(score, 1);
    }

    if (result.length < 8)
    {
        score = 0;
    }

    result.score = score;

    const QString levels[] = {
        "Очень слабая",
        "Слабая",
        "Средняя",
        "Хорошая",
        "Очень сильная"
    };

    result.verdict = levels[score];

    return result;
}

QString PasswordAnalyzer::humanTime(long double seconds)
{
    if (seconds < 1.0L)
    {
        return "менее секунды";
    }
    if (seconds < 60.0L)
    {
        return QString::number(seconds, 'f', 0) + " сек";
    }
    if (seconds < 3600.0L)
    {
        return QString::number(seconds / 60.0L, 'f', 1) + " мин";
    }
    if (seconds < 86400.0L)
    {
        return QString::number(seconds / 3600.0L, 'f', 1) + " ч";
    }
    if (seconds < 31536000.0L)
    {
        return QString::number(seconds / 86400.0L, 'f', 1) + " дн";
    }
    if (seconds < 3153600000.0L)
    {
        return QString::number(seconds / 31536000.0L, 'f', 1) + " лет";
    }
    return "сотни лет";
}