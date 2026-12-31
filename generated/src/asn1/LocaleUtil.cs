namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;
using Longs = Org.BouncyCastle.Utilities.Longs;

/// <summary>
/// ASN.1 uses an EN locale for its internal formatting. This class finds the nearest equivalent in the
/// current JVM to ensure date formats are always respected.
/// </summary>
public partial class LocaleUtil {
	private static readonly Map<object, object> localeCache = new HashMap<object, object>();

	public static Locale EN_Locale = ForEN();

	private static Locale ForEN() {
		if ("en".EqualsIgnoreCase(Locale.GetDefault().GetLanguage())) {
			return Locale.GetDefault();
		}
		Locale[] locales = Locale.GetAvailableLocales();
		for (int i = 0; i != locales.Length; i++) {
			if ("en".EqualsIgnoreCase(locales[i].GetLanguage())) {
				return locales[i];
			}
		}
		return Locale.GetDefault();
	}

	internal static Date EpochAdjust(Date date) {
		Locale locale = Locale.GetDefault();
		if (locale == null) {
			return date;
		}
		lock (localeCache) {
			long? adj = (long?)localeCache.Get(locale);
			if (adj == null) {
				// The SimpleDateFormat is intentionally constructed without an explicit
				// Locale: this method's job is to detect a per-locale calendar offset
				// (e.g. Thai Buddhist year + 543, Japanese Imperial era) and the only way
				// to do that is to parse "1970-01-01" under the default locale's calendar.
				// Forcing LocaleUtil.EN_Locale here would always return epoch and disable
				// the detection entirely. Do not "fix" by adding a Locale argument.
				SimpleDateFormat dateF = new SimpleDateFormat("yyyyMMddHHmmssz");
				long v = dateF.Parse("19700101000000GMT+00:00").GetTime();
				adj = LongValueOf(v);
				localeCache.Put(locale, adj);
			}
			if (adj.LongValue() != 0L) {
				return new Date(date.GetTime() - adj.LongValue());
			}
			return date;
		}
	}

	private static long? LongValueOf(long v) {
		return Longs.ValueOf(v);
	}
}
