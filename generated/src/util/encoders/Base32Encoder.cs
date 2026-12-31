namespace Org.BouncyCastle.Utilities.Encoders;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Strings = Org.BouncyCastle.Utilities.Strings;

/// <summary>A streaming Base32 encoder.</summary>
public partial class Base32Encoder : IEncoder {
	private static readonly byte[] DEAULT_ENCODING_TABLE = new byte[] { unchecked((byte)('A')), unchecked((byte)('B')), unchecked((byte)('C')), unchecked((byte)('D')), unchecked((byte)('E')), unchecked((byte)('F')), unchecked((byte)('G')), unchecked((byte)('H')), unchecked((byte)('I')), unchecked((byte)('J')), unchecked((byte)('K')), unchecked((byte)('L')), unchecked((byte)('M')), unchecked((byte)('N')), unchecked((byte)('O')), unchecked((byte)('P')), unchecked((byte)('Q')), unchecked((byte)('R')), unchecked((byte)('S')), unchecked((byte)('T')), unchecked((byte)('U')), unchecked((byte)('V')), unchecked((byte)('W')), unchecked((byte)('X')), unchecked((byte)('Y')), unchecked((byte)('Z')), unchecked((byte)('2')), unchecked((byte)('3')), unchecked((byte)('4')), unchecked((byte)('5')), unchecked((byte)('6')), unchecked((byte)('7')) };

	private const byte DEFAULT_PADDING = unchecked((byte)('='));

	/*
	 * set up the decoding table.
	 */
	private readonly byte[] encodingTable;

	private readonly byte padding;

	private readonly byte[] decodingTable = new byte[128];

	protected virtual void InitialiseDecodingTable() {
		for (int i = 0; i < decodingTable.Length; i++) {
			decodingTable[i] = unchecked((byte)(0xff));
		}
		for (int i = 0; i < encodingTable.Length; i++) {
			decodingTable[(sbyte)encodingTable[i]] = (byte)i;
		}
	}

	/// <summary>Base constructor for RFC 4648, Section 6.</summary>
	public Base32Encoder() {
		this.encodingTable = DEAULT_ENCODING_TABLE;
		this.padding = DEFAULT_PADDING;
		InitialiseDecodingTable();
	}

	/// <summary>Constructor allowing the setting of an alternative alphabet.</summary>
	/// <param name="encodingTable">a 32 entry encoding table to do the mapping.</param>
	/// <param name="padding">the padding value to use.</param>
	public Base32Encoder(byte[] encodingTable, byte padding) {
		if (encodingTable.Length != 32) {
			throw new System.ArgumentException("encoding table needs to be length 32");
		}
		this.encodingTable = Arrays.Clone(encodingTable);
		this.padding = padding;
		InitialiseDecodingTable();
	}

	public virtual int Encode(byte[] inBuf, int inOff, int inLen, byte[] outBuf, int outOff) {
		int inPos = inOff;
		int inEnd = inOff + inLen - 4;
		int outPos = outOff;
		while (inPos < inEnd) {
			EncodeBlock(inBuf, inPos, outBuf, outPos);
			inPos += 5;
			outPos += 8;
		}
		int extra = inLen - (inPos - inOff);
		if (extra > 0) {
			byte[] @in = new byte[5];
			JavaSystem.Arraycopy(inBuf, inPos, @in, 0, extra);
			EncodeBlock(@in, 0, outBuf, outPos);
			switch (extra) {
			case 1:
				outBuf[outPos + 2] = padding;
				outBuf[outPos + 3] = padding;
				outBuf[outPos + 4] = padding;
				outBuf[outPos + 5] = padding;
				outBuf[outPos + 6] = padding;
				outBuf[outPos + 7] = padding;
				break;
			case 2:
				outBuf[outPos + 4] = padding;
				outBuf[outPos + 5] = padding;
				outBuf[outPos + 6] = padding;
				outBuf[outPos + 7] = padding;
				break;
			case 3:
				outBuf[outPos + 5] = padding;
				outBuf[outPos + 6] = padding;
				outBuf[outPos + 7] = padding;
				break;
			case 4:
				outBuf[outPos + 7] = padding;
				break;
			}
			outPos += 8;
		}
		return outPos - outOff;
	}

	private void EncodeBlock(byte[] inBuf, int inPos, byte[] outBuf, int outPos) {
		int a1 = (sbyte)inBuf[inPos++];
		int a2 = inBuf[inPos++] & 0xFF;
		int a3 = inBuf[inPos++] & 0xFF;
		int a4 = inBuf[inPos++] & 0xFF;
		int a5 = inBuf[inPos] & 0xFF;
		outBuf[outPos++] = encodingTable[(a1 >>> 3) & 0x1F];
		outBuf[outPos++] = encodingTable[((a1 << 2) | (a2 >>> 6)) & 0x1F];
		outBuf[outPos++] = encodingTable[(a2 >>> 1) & 0x1F];
		outBuf[outPos++] = encodingTable[((a2 << 4) | (a3 >>> 4)) & 0x1F];
		outBuf[outPos++] = encodingTable[((a3 << 1) | (a4 >>> 7)) & 0x1F];
		outBuf[outPos++] = encodingTable[(a4 >>> 2) & 0x1F];
		outBuf[outPos++] = encodingTable[((a4 << 3) | (a5 >>> 5)) & 0x1F];
		outBuf[outPos] = encodingTable[a5 & 0x1F];
	}

	public virtual int GetEncodedLength(int inputLength) {
		return (inputLength + 4) / 5 * 8;
	}

	public virtual int GetMaxDecodedLength(int inputLength) {
		return inputLength / 8 * 5;
	}

	/// <summary>encode the input data producing a base 32 output stream.</summary>
	/// <returns>the number of bytes produced.</returns>
	public virtual int Encode(byte[] buf, int off, int len, System.IO.Stream @out) {
		OutputStream out_ = Org.BouncyCastle.Sharpen.OutputStream.From(@out);
		if (len < 0) {
			return 0;
		}
		byte[] tmp = new byte[72];
		int remaining = len;
		while (remaining > 0) {
			int inLen = JavaMath.Min(45, remaining);
			int outLen = Encode(buf, off, inLen, tmp, 0);
			out_.Write(tmp, 0, outLen);
			off += inLen;
			remaining -= inLen;
		}
		return (len + 2) / 3 * 4;
	}

	private bool Ignore(char c) {
		return (c == '\n' || c == '\r' || c == '\t' || c == ' ');
	}

	/// <summary>
	/// decode the base 32 encoded byte data writing it to the given output stream,
	/// whitespace characters will be ignored.
	/// </summary>
	/// <returns>the number of bytes produced.</returns>
	public virtual int Decode(byte[] data, int off, int length, System.IO.Stream @out) {
		OutputStream out_ = Org.BouncyCastle.Sharpen.OutputStream.From(@out);
		byte b1;
		byte b2;
		byte b3;
		byte b4;
		byte b5;
		byte b6;
		byte b7;
		byte b8;
		byte[] outBuffer = new byte[55];
		int bufOff = 0;
		int outLen = 0;
		int end = off + length;
		while (end > off) {
			if (!Ignore(unchecked((char)(sbyte)data[end - 1]))) {
				break;
			}
			end--;
		}
		// empty data!
		if (end == off) {
			return 0;
		}
		int i = 0;
		int finish = end;
		while (finish > off && i != 8) {
			if (!Ignore(unchecked((char)(sbyte)data[finish - 1]))) {
				i++;
			}
			finish--;
		}
		i = NextI(data, off, finish);
		while (i < finish) {
			b1 = Lookup((sbyte)data[i++]);
			i = NextI(data, i, finish);
			b2 = Lookup((sbyte)data[i++]);
			i = NextI(data, i, finish);
			b3 = Lookup((sbyte)data[i++]);
			i = NextI(data, i, finish);
			b4 = Lookup((sbyte)data[i++]);
			i = NextI(data, i, finish);
			b5 = Lookup((sbyte)data[i++]);
			i = NextI(data, i, finish);
			b6 = Lookup((sbyte)data[i++]);
			i = NextI(data, i, finish);
			b7 = Lookup((sbyte)data[i++]);
			i = NextI(data, i, finish);
			b8 = Lookup((sbyte)data[i++]);
			if (((sbyte)b1 | (sbyte)b2 | (sbyte)b3 | (sbyte)b4 | (sbyte)b5 | (sbyte)b6 | (sbyte)b7 | (sbyte)b8) < 0) {
				throw new System.IO.IOException("invalid characters encountered in base32 data");
			}
			outBuffer[bufOff++] = (byte)(((sbyte)b1 << 3) | ((sbyte)b2 >> 2));
			outBuffer[bufOff++] = (byte)(((sbyte)b2 << 6) | ((sbyte)b3 << 1) | ((sbyte)b4 >> 4));
			outBuffer[bufOff++] = (byte)(((sbyte)b4 << 4) | ((sbyte)b5 >> 1));
			outBuffer[bufOff++] = (byte)(((sbyte)b5 << 7) | ((sbyte)b6 << 2) | ((sbyte)b7 >> 3));
			outBuffer[bufOff++] = (byte)(((sbyte)b7 << 5) | (sbyte)b8);
			if (bufOff == outBuffer.Length) {
				out_.Write(outBuffer);
				bufOff = 0;
			}
			outLen += 5;
			i = NextI(data, i, finish);
		}
		if (bufOff > 0) {
			out_.Write(outBuffer, 0, bufOff);
		}
		int e0 = NextI(data, i, end);
		int e1 = NextI(data, e0 + 1, end);
		int e2 = NextI(data, e1 + 1, end);
		int e3 = NextI(data, e2 + 1, end);
		int e4 = NextI(data, e3 + 1, end);
		int e5 = NextI(data, e4 + 1, end);
		int e6 = NextI(data, e5 + 1, end);
		int e7 = NextI(data, e6 + 1, end);
		if (e7 >= end) {
			throw new System.IO.IOException("truncated final block in base32 data");
		}
		outLen += DecodeLastBlock(out_, unchecked((char)(sbyte)data[e0]), unchecked((char)(sbyte)data[e1]), unchecked((char)(sbyte)data[e2]), unchecked((char)(sbyte)data[e3]), unchecked((char)(sbyte)data[e4]), unchecked((char)(sbyte)data[e5]), unchecked((char)(sbyte)data[e6]), unchecked((char)(sbyte)data[e7]));
		return outLen;
	}

	private int NextI(byte[] data, int i, int finish) {
		while ((i < finish) && Ignore(unchecked((char)(sbyte)data[i]))) {
			i++;
		}
		return i;
	}

	/// <summary>
	/// decode the base 32 encoded String data writing it to the given output stream,
	/// whitespace characters will be ignored.
	/// </summary>
	/// <returns>the number of bytes produced.</returns>
	public virtual int Decode(string data, OutputStream @out) {
		byte[] bytes = Strings.ToByteArray(data);
		return Decode(bytes, 0, bytes.Length, @out);
	}

	private int DecodeLastBlock(OutputStream @out, char c1, char c2, char c3, char c4, char c5, char c6, char c7, char c8) {
		byte b1;
		byte b2;
		byte b3;
		byte b4;
		byte b5;
		byte b6;
		byte b7;
		byte b8;
		if (c8 == (sbyte)padding) {
			if (c7 != (sbyte)padding) {
				b1 = Lookup(c1);
				b2 = Lookup(c2);
				b3 = Lookup(c3);
				b4 = Lookup(c4);
				b5 = Lookup(c5);
				b6 = Lookup(c6);
				b7 = Lookup(c7);
				if (((sbyte)b1 | (sbyte)b2 | (sbyte)b3 | (sbyte)b4 | (sbyte)b5 | (sbyte)b6 | (sbyte)b7) < 0) {
					throw new System.IO.IOException("invalid characters encountered at end of base32 data");
				}
				@out.Write(((sbyte)b1 << 3) | ((sbyte)b2 >> 2));
				@out.Write(((sbyte)b2 << 6) | ((sbyte)b3 << 1) | ((sbyte)b4 >> 4));
				@out.Write(((sbyte)b4 << 4) | ((sbyte)b5 >> 1));
				@out.Write(((sbyte)b5 << 7) | ((sbyte)b6 << 2) | ((sbyte)b7 >> 3));
				return 4;
			}
			if (c6 != (sbyte)padding) {
				throw new System.IO.IOException("invalid characters encountered at end of base32 data");
			}
			if (c5 != (sbyte)padding) {
				b1 = Lookup(c1);
				b2 = Lookup(c2);
				b3 = Lookup(c3);
				b4 = Lookup(c4);
				b5 = Lookup(c5);
				if (((sbyte)b1 | (sbyte)b2 | (sbyte)b3 | (sbyte)b4 | (sbyte)b5) < 0) {
					throw new System.IO.IOException("invalid characters encountered at end of base32 data");
				}
				@out.Write(((sbyte)b1 << 3) | ((sbyte)b2 >> 2));
				@out.Write(((sbyte)b2 << 6) | ((sbyte)b3 << 1) | ((sbyte)b4 >> 4));
				@out.Write(((sbyte)b4 << 4) | ((sbyte)b5 >> 1));
				return 3;
			}
			if (c4 != (sbyte)padding) {
				b1 = Lookup(c1);
				b2 = Lookup(c2);
				b3 = Lookup(c3);
				b4 = Lookup(c4);
				if (((sbyte)b1 | (sbyte)b2 | (sbyte)b3 | (sbyte)b4) < 0) {
					throw new System.IO.IOException("invalid characters encountered at end of base32 data");
				}
				@out.Write(((sbyte)b1 << 3) | ((sbyte)b2 >> 2));
				@out.Write(((sbyte)b2 << 6) | ((sbyte)b3 << 1) | ((sbyte)b4 >> 4));
				return 2;
			}
			if (c3 != (sbyte)padding) {
				throw new System.IO.IOException("invalid characters encountered at end of base32 data");
			}
			b1 = Lookup(c1);
			b2 = Lookup(c2);
			if (((sbyte)b1 | (sbyte)b2) < 0) {
				throw new System.IO.IOException("invalid characters encountered at end of base32 data");
			}
			@out.Write(((sbyte)b1 << 3) | ((sbyte)b2 >> 2));
			return 1;
		}
		else {
			b1 = Lookup(c1);
			b2 = Lookup(c2);
			b3 = Lookup(c3);
			b4 = Lookup(c4);
			b5 = Lookup(c5);
			b6 = Lookup(c6);
			b7 = Lookup(c7);
			b8 = Lookup(c8);
			if (((sbyte)b1 | (sbyte)b2 | (sbyte)b3 | (sbyte)b4 | (sbyte)b5 | (sbyte)b6 | (sbyte)b7 | (sbyte)b8) < 0) {
				throw new System.IO.IOException("invalid characters encountered at end of base32 data");
			}
			@out.Write(((sbyte)b1 << 3) | ((sbyte)b2 >> 2));
			@out.Write(((sbyte)b2 << 6) | ((sbyte)b3 << 1) | ((sbyte)b4 >> 4));
			@out.Write(((sbyte)b4 << 4) | ((sbyte)b5 >> 1));
			@out.Write(((sbyte)b5 << 7) | ((sbyte)b6 << 2) | ((sbyte)b7 >> 3));
			@out.Write(((sbyte)b7 << 5) | (sbyte)b8);
			return 5;
		}
	}

	private byte Lookup(int c) {
		// anything outside the table, a non-ASCII character or a negative byte, is invalid
		return (c >= 0 && c < decodingTable.Length) ? decodingTable[c] : unchecked((byte)(0xff));
	}
}
