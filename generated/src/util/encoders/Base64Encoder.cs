namespace Org.BouncyCastle.Utilities.Encoders;

using Org.BouncyCastle.Sharpen;

/// <summary>A streaming Base64 encoder.</summary>
public partial class Base64Encoder : IEncoder {
	protected readonly byte[] encodingTable = new byte[] { unchecked((byte)('A')), unchecked((byte)('B')), unchecked((byte)('C')), unchecked((byte)('D')), unchecked((byte)('E')), unchecked((byte)('F')), unchecked((byte)('G')), unchecked((byte)('H')), unchecked((byte)('I')), unchecked((byte)('J')), unchecked((byte)('K')), unchecked((byte)('L')), unchecked((byte)('M')), unchecked((byte)('N')), unchecked((byte)('O')), unchecked((byte)('P')), unchecked((byte)('Q')), unchecked((byte)('R')), unchecked((byte)('S')), unchecked((byte)('T')), unchecked((byte)('U')), unchecked((byte)('V')), unchecked((byte)('W')), unchecked((byte)('X')), unchecked((byte)('Y')), unchecked((byte)('Z')), unchecked((byte)('a')), unchecked((byte)('b')), unchecked((byte)('c')), unchecked((byte)('d')), unchecked((byte)('e')), unchecked((byte)('f')), unchecked((byte)('g')), unchecked((byte)('h')), unchecked((byte)('i')), unchecked((byte)('j')), unchecked((byte)('k')), unchecked((byte)('l')), unchecked((byte)('m')), unchecked((byte)('n')), unchecked((byte)('o')), unchecked((byte)('p')), unchecked((byte)('q')), unchecked((byte)('r')), unchecked((byte)('s')), unchecked((byte)('t')), unchecked((byte)('u')), unchecked((byte)('v')), unchecked((byte)('w')), unchecked((byte)('x')), unchecked((byte)('y')), unchecked((byte)('z')), unchecked((byte)('0')), unchecked((byte)('1')), unchecked((byte)('2')), unchecked((byte)('3')), unchecked((byte)('4')), unchecked((byte)('5')), unchecked((byte)('6')), unchecked((byte)('7')), unchecked((byte)('8')), unchecked((byte)('9')), unchecked((byte)('+')), unchecked((byte)('/')) };

	protected byte padding = unchecked((byte)('='));

	/*
	 * set up the decoding table.
	 */
	protected readonly byte[] decodingTable = new byte[128];

	protected virtual void InitialiseDecodingTable() {
		for (int i = 0; i < decodingTable.Length; i++) {
			decodingTable[i] = unchecked((byte)(0xff));
		}
		for (int i = 0; i < encodingTable.Length; i++) {
			decodingTable[(sbyte)encodingTable[i]] = (byte)i;
		}
	}

	public Base64Encoder() {
		InitialiseDecodingTable();
	}

	public virtual int Encode(byte[] inBuf, int inOff, int inLen, byte[] outBuf, int outOff) {
		int inPos = inOff;
		int inEnd = inOff + inLen - 2;
		int outPos = outOff;
		while (inPos < inEnd) {
			int a1 = (sbyte)inBuf[inPos++];
			int a2 = inBuf[inPos++] & 0xFF;
			int a3 = inBuf[inPos++] & 0xFF;
			outBuf[outPos++] = encodingTable[(a1 >>> 2) & 0x3F];
			outBuf[outPos++] = encodingTable[((a1 << 4) | (a2 >>> 4)) & 0x3F];
			outBuf[outPos++] = encodingTable[((a2 << 2) | (a3 >>> 6)) & 0x3F];
			outBuf[outPos++] = encodingTable[a3 & 0x3F];
		}
		switch (inLen - (inPos - inOff)) {
		case 1:
			{
				int a1 = inBuf[inPos++] & 0xFF;
				outBuf[outPos++] = encodingTable[(a1 >>> 2) & 0x3F];
				outBuf[outPos++] = encodingTable[(a1 << 4) & 0x3F];
				outBuf[outPos++] = padding;
				outBuf[outPos++] = padding;
				break;
			}
		case 2:
			{
				int a1 = inBuf[inPos++] & 0xFF;
				int a2 = inBuf[inPos++] & 0xFF;
				outBuf[outPos++] = encodingTable[(a1 >>> 2) & 0x3F];
				outBuf[outPos++] = encodingTable[((a1 << 4) | (a2 >>> 4)) & 0x3F];
				outBuf[outPos++] = encodingTable[(a2 << 2) & 0x3F];
				outBuf[outPos++] = padding;
				break;
			}
		}
		return outPos - outOff;
	}

	public virtual int GetEncodedLength(int inputLength) {
		return (inputLength + 2) / 3 * 4;
	}

	public virtual int GetMaxDecodedLength(int inputLength) {
		return inputLength / 4 * 3;
	}

	/// <summary>encode the input data producing a base 64 output stream.</summary>
	/// <returns>the number of bytes produced.</returns>
	public virtual int Encode(byte[] buf, int off, int len, System.IO.Stream @out) {
		OutputStream out_ = Org.BouncyCastle.Sharpen.OutputStream.From(@out);
		if (len < 0) {
			return 0;
		}
		byte[] tmp = new byte[72];
		int remaining = len;
		while (remaining > 0) {
			int inLen = JavaMath.Min(54, remaining);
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
	/// decode the base 64 encoded byte data writing it to the given output stream,
	/// whitespace characters will be ignored.
	/// </summary>
	/// <returns>the number of bytes produced.</returns>
	public virtual int Decode(byte[] data, int off, int length, System.IO.Stream @out) {
		OutputStream out_ = Org.BouncyCastle.Sharpen.OutputStream.From(@out);
		byte b1;
		byte b2;
		byte b3;
		byte b4;
		byte[] outBuffer = new byte[54];
		// S/MIME standard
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
		while (finish > off && i != 4) {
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
			if (((sbyte)b1 | (sbyte)b2 | (sbyte)b3 | (sbyte)b4) < 0) {
				throw new System.IO.IOException("invalid characters encountered in base64 data");
			}
			outBuffer[bufOff++] = (byte)(((sbyte)b1 << 2) | ((sbyte)b2 >> 4));
			outBuffer[bufOff++] = (byte)(((sbyte)b2 << 4) | ((sbyte)b3 >> 2));
			outBuffer[bufOff++] = (byte)(((sbyte)b3 << 6) | (sbyte)b4);
			if (bufOff == outBuffer.Length) {
				out_.Write(outBuffer);
				bufOff = 0;
			}
			outLen += 3;
			i = NextI(data, i, finish);
		}
		if (bufOff > 0) {
			out_.Write(outBuffer, 0, bufOff);
		}
		int e0 = NextI(data, i, end);
		int e1 = NextI(data, e0 + 1, end);
		int e2 = NextI(data, e1 + 1, end);
		int e3 = NextI(data, e2 + 1, end);
		if (e3 >= end) {
			throw new System.IO.IOException("truncated final block in base64 data");
		}
		outLen += DecodeLastBlock(out_, unchecked((char)(sbyte)data[e0]), unchecked((char)(sbyte)data[e1]), unchecked((char)(sbyte)data[e2]), unchecked((char)(sbyte)data[e3]));
		return outLen;
	}

	private int NextI(byte[] data, int i, int finish) {
		while ((i < finish) && Ignore(unchecked((char)(sbyte)data[i]))) {
			i++;
		}
		return i;
	}

	/// <summary>
	/// decode the base 64 encoded String data writing it to the given output stream,
	/// whitespace characters will be ignored.
	/// </summary>
	/// <returns>the number of bytes produced.</returns>
	public virtual int Decode(string data, OutputStream @out) {
		byte b1;
		byte b2;
		byte b3;
		byte b4;
		byte[] outBuffer = new byte[54];
		// S/MIME standard
		int bufOff = 0;
		int length = 0;
		int end = data.Length;
		while (end > 0) {
			if (!Ignore(data[end - 1])) {
				break;
			}
			end--;
		}
		// empty data!
		if (end == 0) {
			return 0;
		}
		int i = 0;
		int finish = end;
		while (finish > 0 && i != 4) {
			if (!Ignore(data[finish - 1])) {
				i++;
			}
			finish--;
		}
		i = NextI(data, 0, finish);
		while (i < finish) {
			b1 = Lookup(data[i++]);
			i = NextI(data, i, finish);
			b2 = Lookup(data[i++]);
			i = NextI(data, i, finish);
			b3 = Lookup(data[i++]);
			i = NextI(data, i, finish);
			b4 = Lookup(data[i++]);
			if (((sbyte)b1 | (sbyte)b2 | (sbyte)b3 | (sbyte)b4) < 0) {
				throw new System.IO.IOException("invalid characters encountered in base64 data");
			}
			outBuffer[bufOff++] = (byte)(((sbyte)b1 << 2) | ((sbyte)b2 >> 4));
			outBuffer[bufOff++] = (byte)(((sbyte)b2 << 4) | ((sbyte)b3 >> 2));
			outBuffer[bufOff++] = (byte)(((sbyte)b3 << 6) | (sbyte)b4);
			length += 3;
			if (bufOff == outBuffer.Length) {
				@out.Write(outBuffer);
				bufOff = 0;
			}
			i = NextI(data, i, finish);
		}
		if (bufOff > 0) {
			@out.Write(outBuffer, 0, bufOff);
		}
		int e0 = NextI(data, i, end);
		int e1 = NextI(data, e0 + 1, end);
		int e2 = NextI(data, e1 + 1, end);
		int e3 = NextI(data, e2 + 1, end);
		if (e3 >= end) {
			throw new System.IO.IOException("truncated final block in base64 data");
		}
		length += DecodeLastBlock(@out, data[e0], data[e1], data[e2], data[e3]);
		return length;
	}

	private int DecodeLastBlock(OutputStream @out, char c1, char c2, char c3, char c4) {
		byte b1;
		byte b2;
		byte b3;
		byte b4;
		if (c3 == (sbyte)padding) {
			if (c4 != (sbyte)padding) {
				throw new System.IO.IOException("invalid characters encountered at end of base64 data");
			}
			b1 = Lookup(c1);
			b2 = Lookup(c2);
			if (((sbyte)b1 | (sbyte)b2) < 0) {
				throw new System.IO.IOException("invalid characters encountered at end of base64 data");
			}
			@out.Write(((sbyte)b1 << 2) | ((sbyte)b2 >> 4));
			return 1;
		}
		else if (c4 == (sbyte)padding) {
			b1 = Lookup(c1);
			b2 = Lookup(c2);
			b3 = Lookup(c3);
			if (((sbyte)b1 | (sbyte)b2 | (sbyte)b3) < 0) {
				throw new System.IO.IOException("invalid characters encountered at end of base64 data");
			}
			@out.Write(((sbyte)b1 << 2) | ((sbyte)b2 >> 4));
			@out.Write(((sbyte)b2 << 4) | ((sbyte)b3 >> 2));
			return 2;
		}
		else {
			b1 = Lookup(c1);
			b2 = Lookup(c2);
			b3 = Lookup(c3);
			b4 = Lookup(c4);
			if (((sbyte)b1 | (sbyte)b2 | (sbyte)b3 | (sbyte)b4) < 0) {
				throw new System.IO.IOException("invalid characters encountered at end of base64 data");
			}
			@out.Write(((sbyte)b1 << 2) | ((sbyte)b2 >> 4));
			@out.Write(((sbyte)b2 << 4) | ((sbyte)b3 >> 2));
			@out.Write(((sbyte)b3 << 6) | (sbyte)b4);
			return 3;
		}
	}

	private int NextI(string data, int i, int finish) {
		while ((i < finish) && Ignore(data[i])) {
			i++;
		}
		return i;
	}

	private byte Lookup(int c) {
		// anything outside the table, a non-ASCII character or a negative byte, is invalid
		return (c >= 0 && c < decodingTable.Length) ? decodingTable[c] : unchecked((byte)(0xff));
	}
}
