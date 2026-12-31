namespace Org.BouncyCastle.Bcpg.OpenPgp.Api.Util;

using Org.BouncyCastle.Sharpen;

/// <summary>Utility class for parsing and formatting UTC timestamps.</summary>
public partial class UtcUtil {
	private static SimpleDateFormat Utc() {
		// Java's SimpleDateFormat is not thread-safe, therefore we return a new instance on every invocation.
		// See https://stackoverflow.com/a/6840856/11150851
		SimpleDateFormat format = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss z");
		format.SetTimeZone(TimeZone.GetTimeZone("UTC"));
		return format;
	}

	/// <summary>Format a <c>Date</c> as UTC timestamp.</summary>
	/// <param name="timestamp">date</param>
	/// <returns>formatted timestamp</returns>
	public static string Format(Date timestamp) {
		return Utc().Format(timestamp);
	}

	/// <summary>
	/// Parse a UTC timestamp.
	/// The timestamp needs to be provided in the form 'yyyy-MM-dd HH:mm:ss z'.
	/// </summary>
	/// <param name="utcTimestamp">timestamp</param>
	/// <returns>date</returns>
	public static Date Parse(string utcTimestamp) {
		try {
			return Utc().Parse(utcTimestamp);
		}
		catch (ParseException e) {
			throw new System.ArgumentException("Malformed UTC timestamp: " + utcTimestamp, e);
		}
	}
}
