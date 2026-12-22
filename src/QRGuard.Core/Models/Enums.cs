namespace QRGuard.Core.Models;

/// <summary>
/// QR kod içerisinden ayrıştırılan ham içeriğin türü.
/// </summary>
public enum PayloadType
{
    Unknown = 0,
    Url = 1,
    Wifi = 2,
    Sms = 3,
    Tel = 4,
    Mailto = 5,
    VCard = 6,
    PlainText = 7,

    /// <summary>Web sayfası yerine yüklü bir uygulamayı açan içerik (ör. sgnl://, tg://, intent://).</summary>
    AppLink = 8
}

/// <summary>
/// Analiz motorlarının ürettiği risk seviyesi sınıflandırması.
/// </summary>
public enum RiskLevel
{
    Low = 0,
    Medium = 1,
    High = 2
}

/// <summary>
/// Teknik bulgunun ait olduğu analiz kategorisi.
/// </summary>
public enum FindingCategory
{
    Payload = 0,
    Lexical = 1,
    Domain = 2,
    Shortener = 3,
    Redirect = 4,
    Security = 5,
    Content = 6,
    Reputation = 7
}

/// <summary>
/// Bir teknik kontrolün veya bulgunun doğrulama durumu.
/// </summary>
public enum VerificationStatus
{
    Verified = 0,
    Unverified = 1
}

/// <summary>
/// Analiz isteğinde veya arayüzde seçilebilen değerlendirme modu.
/// </summary>
public enum AnalysisMode
{
    MethodA = 0,
    MethodB = 1,
    MethodC = 2,
    Compare = 3
}
