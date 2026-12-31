namespace Org.BouncyCastle.Utilities;

using Org.BouncyCastle.Sharpen;
using Utf8 = Org.BouncyCastle.Utilities.Encoders.Utf8;

/// <summary>String utilities.</summary>
public sealed partial class Strings {
	private static string LINE_SEPARATOR;

	public static string FromUtf8ByteArray(byte[] bytes) {
		return FromUtf8ByteArray(bytes, 0, bytes.Length);
	}

	public static string FromUtf8ByteArray(byte[] bytes, int off, int length) {
		char[] chars = new char[length];
		int len = Utf8.TranscodeToUTF16(bytes, off, length, chars);
		if (len < 0) {
			throw new System.ArgumentException("Invalid UTF-8 input");
		}
		return global::Org.BouncyCastle.Sharpen.Strings.New(chars, 0, len);
	}

	/// <summary>Decode a UTF-8 encoding, optionally replacing malformed input rather than failing.</summary>
	/// <param name="bytes">the UTF-8 encoding.</param>
	/// <param name="lenient">
	/// true to decode each maximal subpart of an ill-formed sequence as U+FFFD, false to
	///                throw an IllegalArgumentException as <see cref="Strings.FromUtf8ByteArray"/> does.
	/// </param>
	/// <returns>the decoded string.</returns>
	/// <seealso cref="Utf8.TranscodeToUTF16"/>
	public static string FromUtf8ByteArray(byte[] bytes, bool lenient) {
		return FromUtf8ByteArray(bytes, 0, bytes.Length, lenient);
	}

	/// <summary>Decode part of a UTF-8 encoding, optionally replacing malformed input rather than failing.</summary>
	/// <param name="bytes">the array holding the UTF-8 encoding.</param>
	/// <param name="off">the offset of the encoding in bytes.</param>
	/// <param name="length">the length of the encoding.</param>
	/// <param name="lenient">
	/// true to decode each maximal subpart of an ill-formed sequence as U+FFFD, false to
	///                throw an IllegalArgumentException as <see cref="Strings.FromUtf8ByteArray"/> does.
	/// </param>
	/// <returns>the decoded string.</returns>
	/// <seealso cref="Utf8.TranscodeToUTF16"/>
	public static string FromUtf8ByteArray(byte[] bytes, int off, int length, bool lenient) {
		char[] chars = new char[length];
		int len = Utf8.TranscodeToUTF16(bytes, off, length, chars, lenient);
		if (len < 0) {
			throw new System.ArgumentException("Invalid UTF-8 input");
		}
		return global::Org.BouncyCastle.Sharpen.Strings.New(chars, 0, len);
	}

	public static byte[] ToUtf8ByteArray(string @string) {
		return ToUtf8ByteArray(@string.ToCharArray());
	}

	public static byte[] ToUtf8ByteArray(char[] @string) {
		return ToUtf8ByteArray(@string, 0, @string.Length);
	}

	public static byte[] ToUtf8ByteArray(char[] cs, int csOff, int csLen) {
		ByteArrayOutputStream bOut = new ByteArrayOutputStream();
		try {
			ToUtf8ByteArray(cs, csOff, csLen, bOut);
		}
		catch (System.IO.IOException e) {
			throw Exceptions.IllegalStateException("cannot encode string to byte array!", e);
		}
		return bOut.ToByteArray();
	}

	public static void ToUtf8ByteArray(char[] @string, OutputStream sOut) {
		ToUtf8ByteArray(@string, 0, @string.Length, sOut);
	}

	public static void ToUtf8ByteArray(char[] cs, int csOff, int csLen, OutputStream sOut) {
		if (csLen < 1) {
			return;
		}
		byte[] buf = new byte[64];
		int bufPos = 0;
		int i = 0;
		do {
			int c = cs[csOff + i++];
			if (c < 0x0080) {
				buf[bufPos++] = (byte)c;
			}
			else if (c < 0x0800) {
				buf[bufPos++] = (byte)(0xC0 | (c >> 6));
				buf[bufPos++] = (byte)(0x80 | (c & 0x3F));
			}
			else if (c >= 0xD800 && c <= 0xDFFF) {
				/*
				 * Various checks that shouldn't fail unless the Java String class has a bug.
				 */
				int W1 = c;
				if (W1 > 0xDBFF) {
					throw new System.InvalidOperationException("invalid UTF-16 high surrogate");
				}
				if (i >= csLen) {
					throw new System.InvalidOperationException("invalid UTF-16 codepoint (truncated surrogate pair)");
				}
				int W2 = cs[csOff + i++];
				if (W2 < 0xDC00 || W2 > 0xDFFF) {
					throw new System.InvalidOperationException("invalid UTF-16 low surrogate");
				}
				int codePoint = (((W1 & 0x03FF) << 10) | (W2 & 0x03FF)) + 0x10000;
				buf[bufPos++] = (byte)(0xF0 | (codePoint >> 18));
				buf[bufPos++] = (byte)(0x80 | ((codePoint >> 12) & 0x3F));
				buf[bufPos++] = (byte)(0x80 | ((codePoint >> 6) & 0x3F));
				buf[bufPos++] = (byte)(0x80 | (codePoint & 0x3F));
			}
			else {
				buf[bufPos++] = (byte)(0xE0 | (c >> 12));
				buf[bufPos++] = (byte)(0x80 | ((c >> 6) & 0x3F));
				buf[bufPos++] = (byte)(0x80 | (c & 0x3F));
			}
			if (bufPos + 4 > buf.Length) {
				sOut.Write(buf, 0, bufPos);
				bufPos = 0;
			}
		} while (i < csLen);
		if (bufPos > 0) {
			sOut.Write(buf, 0, bufPos);
			//            bufPos = 0;
		}
	}

	/// <summary>A locale independent version of toUpperCase.</summary>
	/// <param name="string">input to be converted</param>
	/// <returns>a US Ascii uppercase version</returns>
	public static string ToUpperCase(string @string) {
		bool changed = false;
		char[] chars = @string.ToCharArray();
		for (int i = 0; i != chars.Length; i++) {
			char ch = chars[i];
			if ('a' <= ch && 'z' >= ch) {
				changed = true;
				chars[i] = (char)(ch - 'a' + 'A');
			}
		}
		if (changed) {
			return global::Org.BouncyCastle.Sharpen.Strings.New(chars);
		}
		return @string;
	}

	/// <summary>A locale independent version of toLowerCase.</summary>
	/// <param name="string">input to be converted</param>
	/// <returns>a US ASCII lowercase version</returns>
	public static string ToLowerCase(string @string) {
		bool changed = false;
		char[] chars = @string.ToCharArray();
		for (int i = 0; i != chars.Length; i++) {
			char ch = chars[i];
			if ('A' <= ch && 'Z' >= ch) {
				changed = true;
				chars[i] = (char)(ch - 'A' + 'a');
			}
		}
		if (changed) {
			return global::Org.BouncyCastle.Sharpen.Strings.New(chars);
		}
		return @string;
	}

	public static byte[] ToByteArray(char[] chars) {
		byte[] bytes = new byte[chars.Length];
		for (int i = 0; i != bytes.Length; i++) {
			bytes[i] = (byte)chars[i];
		}
		return bytes;
	}

	public static byte[] ToByteArray(string @string) {
		byte[] bytes = new byte[@string.Length];
		for (int i = 0; i != bytes.Length; i++) {
			char ch = @string[i];
			bytes[i] = (byte)ch;
		}
		return bytes;
	}

	public static int ToByteArray(string s, byte[] buf, int off) {
		int count = s.Length;
		for (int i = 0; i < count; ++i) {
			char c = s[i];
			buf[off + i] = (byte)c;
		}
		return count;
	}

	/// <summary>Constant time string comparison.</summary>
	/// <param name="a">a string.</param>
	/// <param name="b">another string to compare to a.</param>
	/// <returns>true if a and b represent the same string, false otherwise.</returns>
	public static bool ConstantTimeAreEqual(string a, string b) {
		bool isEqual = a.Length == b.Length;
		int len = a.Length;
		if (isEqual) {
			for (int i = 0; i != len; i++) {
				isEqual &= (a[i] == b[i]);
			}
		}
		else {
			for (int i = 0; i != len; i++) {
				isEqual &= (a[i] == ' ');
			}
		}
		return isEqual;
	}

	/// <summary>Convert an array of 8 bit characters into a string.</summary>
	/// <param name="bytes">8 bit characters.</param>
	/// <returns>resulting String.</returns>
	public static string FromByteArray(byte[] bytes) {
		return global::Org.BouncyCastle.Sharpen.Strings.New(AsCharArray(bytes));
	}

	/// <summary>Do a simple conversion of an array of 8 bit characters into a string.</summary>
	/// <param name="bytes">8 bit characters.</param>
	/// <returns>resulting String.</returns>
	public static char[] AsCharArray(byte[] bytes) {
		char[] chars = new char[bytes.Length];
		for (int i = 0; i != chars.Length; i++) {
			chars[i] = (char)(bytes[i] & 0xff);
		}
		return chars;
	}

	public static string[] Split(string input, char delimiter) {
		Vector<object> v = new Vector<object>();
		bool moreTokens = true;
		string subString;
		while (moreTokens) {
			int tokenLocation = input.IndexOfOrdinal(delimiter);
			if (tokenLocation >= 0) {
				subString = input.SubstringTo(0, tokenLocation);
				v.AddElement(subString);
				input = input.Substring(tokenLocation + 1);
			}
			else {
				moreTokens = false;
				v.AddElement(input);
			}
		}
		string[] res = new string[v.Size()];
		for (int i = 0; i != res.Length; i++) {
			res[i] = (string)v.ElementAt(i);
		}
		return res;
	}

	public static IStringList NewList() {
		return new Strings.StringListImpl();
	}

	public static string LineSeparator() {
		return LINE_SEPARATOR;
	}

	internal partial class StringListImpl : ArrayList<string>, IStringList {
		public override bool Add(string s) {
			return base.Add(s);
		}

		public override string Set(int index, string element) {
			return base.Set(index, element);
		}

		public override void Add(int index, string element) {
			base.Add(index, element);
		}

		public virtual string[] ToStringArray() {
			string[] strs = new string[this.Size()];
			for (int i = 0; i != strs.Length; i++) {
				strs[i] = this.Get(i);
			}
			return strs;
		}

		public virtual string[] ToStringArray(int from, int to) {
			string[] strs = new string[to - from];
			for (int i = from; i != this.Size() && i != to; i++) {
				strs[i - from] = this.Get(i);
			}
			return strs;
		}
	}

	static Strings() {
		{
			try {
				LINE_SEPARATOR = JavaSystem.GetProperty("line.separator");
			}
			catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
				try {
					// the harder way
					LINE_SEPARATOR = global::Org.BouncyCastle.Sharpen.Strings.Format("%n");
				}
				catch (System.Exception ef) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(ef)) {
					LINE_SEPARATOR = "\n";
					// we're desperate use this...
				}
			}
		}
	}
}
