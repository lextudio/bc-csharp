namespace Org.BouncyCastle.Utilities.Encoders;

using Org.BouncyCastle.Sharpen;

/// <summary>Utilities for working with UTF-8 encodings.</summary>
/// <remarks>
/// Decoding of UTF-8 is based on a presentation by Bob Steagall at CppCon2018 (see
/// https://github.com/BobSteagall/CppCon2018). It uses a Deterministic Finite Automaton (DFA) to
/// recognize and decode multi-byte code points.
/// </remarks>
public partial class Utf8 {
	// Constants for the categorization of code units
	private const byte C_ILL = 0;

	//- C0..C1, F5..FF  ILLEGAL octets that should never appear in a UTF-8 sequence
	private const byte C_CR1 = 1;

	//- 80..8F          Continuation range 1
	private const byte C_CR2 = 2;

	//- 90..9F          Continuation range 2
	private const byte C_CR3 = 3;

	//- A0..BF          Continuation range 3
	private const byte C_L2A = 4;

	//- C2..DF          Leading byte range A / 2-byte sequence
	private const byte C_L3A = 5;

	//- E0              Leading byte range A / 3-byte sequence
	private const byte C_L3B = 6;

	//- E1..EC, EE..EF  Leading byte range B / 3-byte sequence
	private const byte C_L3C = 7;

	//- ED              Leading byte range C / 3-byte sequence
	private const byte C_L4A = 8;

	//- F0              Leading byte range A / 4-byte sequence
	private const byte C_L4B = 9;

	//- F1..F3          Leading byte range B / 4-byte sequence
	private const byte C_L4C = 10;

	//- F4              Leading byte range C / 4-byte sequence
	//  private static final byte C_ASC = 11;           //- 00..7F          ASCII leading byte range
	// Constants for the states of a DFA
	private const byte S_ERR = unchecked((byte)(-2));

	//- Error state
	private const byte S_END = unchecked((byte)(-1));

	//- End (or Accept) state
	private const byte S_CS1 = 0x00;

	//- Continuation state 1
	private const byte S_CS2 = 0x10;

	//- Continuation state 2
	private const byte S_CS3 = 0x20;

	//- Continuation state 3
	private const byte S_P3A = 0x30;

	//- Partial 3-byte sequence state A
	private const byte S_P3B = 0x40;

	//- Partial 3-byte sequence state B
	private const byte S_P4A = 0x50;

	//- Partial 4-byte sequence state A
	private const byte S_P4B = 0x60;

	//- Partial 4-byte sequence state B
	private static readonly short[] firstUnitTable;

	private static readonly byte[] transitionTable;

	private static void Fill(byte[] table, int first, int last, byte b) {
		for (int i = first; i <= last; ++i) {
			table[i] = b;
		}
	}

	/// <summary>
	/// Transcode a UTF-8 encoding into a UTF-16 representation. In the general case the output
	/// <c>utf16</c> array should be at least as long as the input <c>utf8</c> one to handle
	/// arbitrary inputs. The number of output UTF-16 code units is returned, or -1 if any errors are
	/// encountered (in which case an arbitrary amount of data may have been written into the output
	/// array). Errors that will be detected are malformed UTF-8, including incomplete, truncated or
	/// "overlong" encodings, and unmappable code points. In particular, no unmatched surrogates will
	/// be produced. An error will also result if <c>utf16</c> is found to be too small to store the
	/// complete output.
	/// </summary>
	/// <param name="utf8">A non-null array containing a well-formed UTF-8 encoding.</param>
	/// <param name="utf16">
	/// A non-null array, at least as long as the <c>utf8</c> array in order to ensure
	///              the output will fit.
	/// </param>
	/// <returns>
	/// The number of UTF-16 code units written to <c>utf16</c> (beginning from index 0), or
	/// else -1 if the input was either malformed or encoded any unmappable characters, or if
	/// the <c>utf16</c> is too small.
	/// </returns>
	public static int TranscodeToUTF16(byte[] utf8, char[] utf16) {
		return TranscodeToUTF16(utf8, 0, utf8.Length, utf16);
	}

	/// <summary>
	/// Transcode a UTF-8 encoding into a UTF-16 representation. In the general case the output
	/// <c>utf16</c> array should be at least as long as the input length from <c>utf8</c> to handle
	/// arbitrary inputs. The number of output UTF-16 code units is returned, or -1 if any errors are
	/// encountered (in which case an arbitrary amount of data may have been written into the output
	/// array). Errors that will be detected are malformed UTF-8, including incomplete, truncated or
	/// "overlong" encodings, and unmappable code points. In particular, no unmatched surrogates will
	/// be produced. An error will also result if <c>utf16</c> is found to be too small to store the
	/// complete output.
	/// </summary>
	/// <param name="utf8">A non-null array containing a well-formed UTF-8 encoding.</param>
	/// <param name="utf8Off">start position in the array for the well-formed encoding.</param>
	/// <param name="utf8Length">length in bytes of the well-formed encoding.</param>
	/// <param name="utf16">
	/// A non-null array, at least as long as the <c>utf8</c> array in order to ensure
	///              the output will fit.
	/// </param>
	/// <returns>
	/// The number of UTF-16 code units written to <c>utf16</c> (beginning from index 0), or
	/// else -1 if the input was either malformed or encoded any unmappable characters, or if
	/// the <c>utf16</c> is too small.
	/// </returns>
	public static int TranscodeToUTF16(byte[] utf8, int utf8Off, int utf8Length, char[] utf16) {
		return TranscodeToUTF16(utf8, utf8Off, utf8Length, utf16, false);
	}

	/// <summary>
	/// Transcode a UTF-8 encoding into a UTF-16 representation, optionally replacing malformed input
	/// rather than failing.
	/// </summary>
	/// <param name="utf8">A non-null array containing a UTF-8 encoding.</param>
	/// <param name="utf8Off">start position in the array for the encoding.</param>
	/// <param name="utf8Length">length in bytes of the encoding.</param>
	/// <param name="utf16">
	/// A non-null array, at least as long as <c>utf8Length</c> in order to ensure
	///                   the output will fit.
	/// </param>
	/// <param name="lenient">true to replace malformed input with U+FFFD, false to fail on it.</param>
	/// <returns>
	/// The number of UTF-16 code units written to <c>utf16</c> (beginning from index 0), or
	/// else -1 if the <c>utf16</c> is too small, or, when not lenient, if the input was malformed or
	/// encoded any unmappable characters.
	/// </returns>
	/// <remarks>
	/// With <c>lenient</c> false this behaves exactly as
	/// <see cref="Utf8.TranscodeToUTF16"/>. With <c>lenient</c> true, each maximal
	/// subpart of an ill-formed sequence is replaced by a single U+FFFD REPLACEMENT CHARACTER, as
	/// recommended in the Unicode Standard, ch. 3, "U+FFFD Substitution of Maximal Subparts" (the
	/// practice the WHATWG Encoding Standard also requires): a byte that cannot begin a sequence is
	/// replaced on its own, a sequence broken by an unexpected byte is replaced up to but not
	/// including that byte, which is then decoded afresh, and a sequence truncated by the end of the
	/// input is replaced. Well-formed input is decoded identically in either mode, and no unmatched
	/// surrogates are produced. Each replacement accounts for at least one input byte, so an output
	/// array at least as long as the input is still sufficient; -1 is then returned only if
	/// <c>utf16</c> is too small.
	/// </remarks>
	public static int TranscodeToUTF16(byte[] utf8, int utf8Off, int utf8Length, char[] utf16, bool lenient) {
		int i = utf8Off;
		int j = 0;
		int maxI = utf8Off + utf8Length;
		while (i < maxI) {
			byte codeUnit = utf8[i++];
			if ((sbyte)codeUnit >= 0) {
				if (j >= utf16.Length) {
					return -1;
				}
				utf16[j++] = unchecked((char)(sbyte)codeUnit);
				continue;
			}
			short first = firstUnitTable[codeUnit & 0x7F];
			int codePoint = first >>> 8;
			byte state = (byte)first;
			while ((sbyte)state >= 0) {
				if (i >= maxI) {
					if (!lenient) {
						return -1;
					}
					// sequence truncated by the end of the input
					state = S_ERR;
					break;
				}
				codeUnit = utf8[i++];
				codePoint = (codePoint << 6) | (codeUnit & 0x3F);
				state = transitionTable[(sbyte)state + ((codeUnit & 0xFF) >>> 4)];
				if (state == S_ERR && lenient) {
					// the byte that broke the sequence is not part of it, so decode it afresh
					--i;
				}
			}
			if (state == S_ERR) {
				if (!lenient || j >= utf16.Length) {
					return -1;
				}
				utf16[j++] = '\ufffd';
				continue;
			}
			if (codePoint <= 0xFFFF) {
				if (j >= utf16.Length) {
					return -1;
				}
				// Code points from U+D800 to U+DFFF are caught by the DFA
				utf16[j++] = (char)codePoint;
			}
			else {
				if (j >= utf16.Length - 1) {
					return -1;
				}
				// Code points above U+10FFFF are caught by the DFA
				utf16[j++] = (char)(0xD7C0 + (codePoint >>> 10));
				// [0xD800, 0xDBFF] high surrogate (W1)
				utf16[j++] = (char)(0xDC00 | (codePoint & 0x3FF));
				// [0xDC00, 0xDFFF] low surrogate (W2)
			}
		}
		return j;
	}

	static Utf8() {
		firstUnitTable = new short[128];
		transitionTable = new byte[(sbyte)S_P4B + 16];
		{
			byte[] categories = new byte[128];
			Fill(categories, 0x00, 0x0F, C_CR1);
			Fill(categories, 0x10, 0x1F, C_CR2);
			Fill(categories, 0x20, 0x3F, C_CR3);
			Fill(categories, 0x40, 0x41, C_ILL);
			Fill(categories, 0x42, 0x5F, C_L2A);
			Fill(categories, 0x60, 0x60, C_L3A);
			Fill(categories, 0x61, 0x6C, C_L3B);
			Fill(categories, 0x6D, 0x6D, C_L3C);
			Fill(categories, 0x6E, 0x6F, C_L3B);
			Fill(categories, 0x70, 0x70, C_L4A);
			Fill(categories, 0x71, 0x73, C_L4B);
			Fill(categories, 0x74, 0x74, C_L4C);
			Fill(categories, 0x75, 0x7F, C_ILL);
			Fill(transitionTable, 0, transitionTable.Length - 1, S_ERR);
			Fill(transitionTable, (sbyte)S_CS1 + 0x8, (sbyte)S_CS1 + 0xB, S_END);
			Fill(transitionTable, (sbyte)S_CS2 + 0x8, (sbyte)S_CS2 + 0xB, S_CS1);
			Fill(transitionTable, (sbyte)S_CS3 + 0x8, (sbyte)S_CS3 + 0xB, S_CS2);
			Fill(transitionTable, (sbyte)S_P3A + 0xA, (sbyte)S_P3A + 0xB, S_CS1);
			Fill(transitionTable, (sbyte)S_P3B + 0x8, (sbyte)S_P3B + 0x9, S_CS1);
			Fill(transitionTable, (sbyte)S_P4A + 0x9, (sbyte)S_P4A + 0xB, S_CS2);
			Fill(transitionTable, (sbyte)S_P4B + 0x8, (sbyte)S_P4B + 0x8, S_CS2);
			byte[] firstUnitMasks = new byte[] { 0x00, 0x00, 0x00, 0x00, 0x1F, 0x0F, 0x0F, 0x0F, 0x07, 0x07, 0x07 };
			byte[] firstUnitTransitions = new byte[] { S_ERR, S_ERR, S_ERR, S_ERR, S_CS1, S_P3A, S_CS2, S_P3B, S_P4A, S_CS3, S_P4B };
			for (int i = 0x00; i < 0x80; ++i) {
				byte category = categories[i];
				int codePoint = i & (sbyte)firstUnitMasks[(sbyte)category];
				byte state = firstUnitTransitions[(sbyte)category];
				firstUnitTable[i] = (short)((codePoint << 8) | (sbyte)state);
			}
		}
	}
}
