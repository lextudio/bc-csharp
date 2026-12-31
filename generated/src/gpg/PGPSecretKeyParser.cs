namespace Org.BouncyCastle.Gpg;

using Org.BouncyCastle.Sharpen;
using OpenedPgpKeyData = Org.BouncyCastle.Bcpg.OpenPgp.OpenedPgpKeyData;
using PgpExtendedKeyHeader = Org.BouncyCastle.Bcpg.OpenPgp.PgpExtendedKeyHeader;
using Strings = Org.BouncyCastle.Utilities.Strings;

public partial class PgpSecretKeyParser {
	/// <summary>Test if the stream supports extended</summary>
	/// <remarks>Throws <c>IOException</c></remarks>
	public static bool IsExtendedSExpression(InputStream inputStream) {
		if (!inputStream.MarkSupported()) {
			throw new System.IO.IOException("input stream must support mark");
		}
		inputStream.Mark(1);
		int c = inputStream.Read();
		inputStream.Reset();
		// -1 is end of input, not an extended expression: treating it as one sent an empty stream
		// into the header loop below, which has no exit until it reads a "Key" header.
		return c != -1 && c != '(';
	}

	private static int LastIndexOfWhitespace(string str) {
		if (str.Length == 0) {
			return -1;
		}
		for (int t = str.Length - 1; t >= 0; t--) {
			char c = str[t];
			if (c <= 32) {
				return t;
			}
		}
		return -1;
	}

	/// <returns>
	/// true if the delimiter was found, false if the stream ended first. The caller has to
	///         be able to tell the two apart: the header loop in <see cref="PgpSecretKeyParser.Parse"/> exits only on a
	///         "Key" header, so on a truncated stream it would otherwise spin forever accumulating
	///         nothing.
	/// </returns>
	private static bool ConsumeUntil(InputStream src, char item, ByteArrayOutputStream accumulator) {
		accumulator.Reset();
		int c;
		while ((c = src.Read()) > -1) {
			if (c == item) {
				return true;
			}
			accumulator.Write(c);
		}
		return false;
	}

	public static OpenedPgpKeyData Parse(InputStream src, int maxExpressionDepth) {
		OpenedPgpKeyData.Builder builder = OpenedPgpKeyData.DoBuilder();
		if (IsExtendedSExpression(src)) {
			ByteArrayOutputStream accumulator = new ByteArrayOutputStream();
			string key = null;
			for (; ; ) {
				if (!ConsumeUntil(src, ':', accumulator)) {
					throw new System.IO.IOException("end of input before the Key header of an extended key expression");
				}
				string hunk = Strings.FromByteArray(accumulator.ToByteArray()).TrimAscii();
				int ws = LastIndexOfWhitespace(hunk);
				if (ws == -1) {
					key = hunk;
				}
				else {
					builder.Add(new PgpExtendedKeyHeader(key, hunk.SubstringTo(0, ws)));
					key = hunk.Substring(ws).TrimAscii();
				}
				if (key.EqualsIgnoreCase("Key")) {
					break;
				}
			}
		}
		builder.SetKeyExpression(SExpression.Parse(src, maxExpressionDepth));
		return builder.Build();
	}
}
