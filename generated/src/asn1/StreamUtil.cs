namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;
using Properties = Org.BouncyCastle.Utilities.Properties;

internal partial class StreamUtil {
	internal static void CheckLength(int length, int limit) {
		if (length > limit) {
			throw new Asn1Exception("corrupted stream - out of bounds length found: " + length + " > " + limit);
		}
	}

	internal static void CheckLength(long length, long limit) {
		if (length > limit) {
			throw new Asn1Exception("corrupted stream - out of bounds length found: " + length + " > " + limit);
		}
	}

	internal static int DecrementDepth(int parentDepth) {
		if (parentDepth <= 0) {
			throw new Asn1Exception("maximum nested construction level reached");
		}
		return parentDepth - 1;
	}

	internal static int FindDepth() {
		return JavaMath.Max(0, Properties.AsInteger(Properties.Asn1MaxConsDepth, 64));
	}

	/// <summary>Find out possible longest length, capped by available memory.</summary>
	/// <param name="in">input stream of interest</param>
	/// <returns>length calculation or MAX_VALUE.</returns>
	internal static int FindLimit(InputStream @in) {
		if (@in is LimitedInputStream) {
			return ((LimitedInputStream)@in).Limit;
		}
		else if (@in is Asn1InputStream) {
			return ((Asn1InputStream)@in).Limit;
		}
		else if (@in is ByteArrayInputStream) {
			return ((ByteArrayInputStream)@in).Available();
		}
		else if (@in is FileInputStream) {
			try {
				FileChannel channel = ((FileInputStream)@in).GetChannel();
				long size = (channel != null) ? channel.Size() : Integer.MAX_VALUE;
				if (size < Integer.MAX_VALUE) {
					return (int)size;
				}
			}
			catch (System.IO.IOException e) {
				// ignore - they'll find out soon enough!
			}
		}
		string limit = Properties.GetPropertyValue(Properties.Asn1MaxLimit);
		if (limit != null) {
			switch (limit[limit.Length - 1]) {
			case 'k':
				return Integer.ParseInt(limit.SubstringTo(0, limit.Length - 1)) * 1024;
			case 'm':
				return Integer.ParseInt(limit.SubstringTo(0, limit.Length - 1)) * 1024 * 1024;
			case 'g':
				return Integer.ParseInt(limit.SubstringTo(0, limit.Length - 1)) * 1024 * 1024 * 1024;
			default:
				return Integer.ParseInt(limit);
			}
		}
		return GetMaxMemory();
	}

	private static int GetMaxMemory() {
		long maxMemory = Runtime.GetRuntime().MaxMemory();
		return (int)System.Math.Min(maxMemory, System.Array.MaxLength);
	}
}
