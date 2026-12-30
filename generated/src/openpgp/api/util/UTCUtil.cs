namespace Org.BouncyCastle.Bcpg.OpenPgp.Api.Util;

using Org.BouncyCastle.Sharpen;

/*
 * Utility class for parsing and formatting UTC timestamps.
 */
public partial class UtcUtil {
	private static SimpleDateFormat Utc() {
		// Java's SimpleDateFormat is not thread-safe, therefore we return a new instance on every invocation.
		// See https://stackoverflow.com/a/6840856/11150851
		SimpleDateFormat format = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss z");
		format.SetTimeZone(TimeZone.GetTimeZone("UTC"));
		return format;
	}

	/*
	 * Format a {@link Date} as UTC timestamp.
	 *
	 * @param timestamp date
	 * @return formatted timestamp
	 */
	public static string Format(Date timestamp) {
		return Utc().Format(timestamp);
	}

	/*
	 * Parse a UTC timestamp.
	 * The timestamp needs to be provided in the form 'yyyy-MM-dd HH:mm:ss z'.
	 *
	 * @param utcTimestamp timestamp
	 * @return date
	 */
	public static Date Parse(string utcTimestamp) {
		try {
			return Utc().Parse(utcTimestamp);
		}
		catch (ParseException e) {
			throw new System.ArgumentException("Malformed UTC timestamp: " + utcTimestamp, e);
		}
	}
}
