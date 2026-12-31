namespace Org.BouncyCastle.Utilities.Encoders;

using Org.BouncyCastle.Sharpen;

/// <summary>A streaming Hex encoder.</summary>
public partial class HexEncoder : IEncoder {
	protected readonly byte[] encodingTable = new byte[] { unchecked((byte)('0')), unchecked((byte)('1')), unchecked((byte)('2')), unchecked((byte)('3')), unchecked((byte)('4')), unchecked((byte)('5')), unchecked((byte)('6')), unchecked((byte)('7')), unchecked((byte)('8')), unchecked((byte)('9')), unchecked((byte)('a')), unchecked((byte)('b')), unchecked((byte)('c')), unchecked((byte)('d')), unchecked((byte)('e')), unchecked((byte)('f')) };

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
		decodingTable['A'] = decodingTable['a'];
		decodingTable['B'] = decodingTable['b'];
		decodingTable['C'] = decodingTable['c'];
		decodingTable['D'] = decodingTable['d'];
		decodingTable['E'] = decodingTable['e'];
		decodingTable['F'] = decodingTable['f'];
	}

	public HexEncoder() {
		InitialiseDecodingTable();
	}

	public virtual int Encode(byte[] inBuf, int inOff, int inLen, byte[] outBuf, int outOff) {
		int inPos = inOff;
		int inEnd = inOff + inLen;
		int outPos = outOff;
		while (inPos < inEnd) {
			int b = inBuf[inPos++] & 0xFF;
			outBuf[outPos++] = encodingTable[b >>> 4];
			outBuf[outPos++] = encodingTable[b & 0xF];
		}
		return outPos - outOff;
	}

	public virtual int GetEncodedLength(int inputLength) {
		return inputLength * 2;
	}

	public virtual int GetMaxDecodedLength(int inputLength) {
		return inputLength / 2;
	}

	/// <summary>encode the input data producing a Hex output stream.</summary>
	/// <returns>the number of bytes produced.</returns>
	public virtual int Encode(byte[] buf, int off, int len, System.IO.Stream @out) {
		OutputStream out_ = Org.BouncyCastle.Sharpen.OutputStream.From(@out);
		if (len < 0) {
			return 0;
		}
		byte[] tmp = new byte[72];
		int remaining = len;
		while (remaining > 0) {
			int inLen = JavaMath.Min(36, remaining);
			int outLen = Encode(buf, off, inLen, tmp, 0);
			out_.Write(tmp, 0, outLen);
			off += inLen;
			remaining -= inLen;
		}
		return len * 2;
	}

	private static bool Ignore(char c) {
		return c == '\n' || c == '\r' || c == '\t' || c == ' ';
	}

	/// <summary>
	/// decode the Hex encoded byte data writing it to the given output stream,
	/// whitespace characters will be ignored.
	/// </summary>
	/// <returns>the number of bytes produced.</returns>
	public virtual int Decode(byte[] data, int off, int length, System.IO.Stream @out) {
		OutputStream out_ = Org.BouncyCastle.Sharpen.OutputStream.From(@out);
		byte b1;
		byte b2;
		int outLen = 0;
		byte[] buf = new byte[36];
		int bufOff = 0;
		int end = off + length;
		while (end > off) {
			if (!Ignore(unchecked((char)(sbyte)data[end - 1]))) {
				break;
			}
			end--;
		}
		int i = off;
		while (i < end) {
			while (i < end && Ignore(unchecked((char)(sbyte)data[i]))) {
				i++;
			}
			b1 = Lookup((sbyte)data[i++]);
			while (i < end && Ignore(unchecked((char)(sbyte)data[i]))) {
				i++;
			}
			b2 = Lookup((sbyte)data[i++]);
			if (((sbyte)b1 | (sbyte)b2) < 0) {
				throw new System.IO.IOException("invalid characters encountered in Hex data");
			}
			buf[bufOff++] = (byte)(((sbyte)b1 << 4) | (sbyte)b2);
			if (bufOff == buf.Length) {
				out_.Write(buf);
				bufOff = 0;
			}
			outLen++;
		}
		if (bufOff > 0) {
			out_.Write(buf, 0, bufOff);
		}
		return outLen;
	}

	/// <summary>
	/// decode the Hex encoded String data writing it to the given output stream,
	/// whitespace characters will be ignored.
	/// </summary>
	/// <returns>the number of bytes produced.</returns>
	public virtual int Decode(string data, OutputStream @out) {
		byte b1;
		byte b2;
		int length = 0;
		byte[] buf = new byte[36];
		int bufOff = 0;
		int end = data.Length;
		while (end > 0) {
			if (!Ignore(data[end - 1])) {
				break;
			}
			end--;
		}
		int i = 0;
		while (i < end) {
			while (i < end && Ignore(data[i])) {
				i++;
			}
			b1 = Lookup(data[i++]);
			while (i < end && Ignore(data[i])) {
				i++;
			}
			b2 = Lookup(data[i++]);
			if (((sbyte)b1 | (sbyte)b2) < 0) {
				throw new System.IO.IOException("invalid characters encountered in Hex string");
			}
			buf[bufOff++] = (byte)(((sbyte)b1 << 4) | (sbyte)b2);
			if (bufOff == buf.Length) {
				@out.Write(buf);
				bufOff = 0;
			}
			length++;
		}
		if (bufOff > 0) {
			@out.Write(buf, 0, bufOff);
		}
		return length;
	}

	internal virtual byte[] DecodeStrict(string str, int off, int len) {
		if (null == str) {
			throw new System.ArgumentNullException(null, "'str' cannot be null");
		}
		if (off < 0 || len < 0 || off > (str.Length - len)) {
			throw new System.IndexOutOfRangeException("invalid offset and/or length specified");
		}
		if (0 != (len & 1)) {
			throw new System.IO.IOException("a hexadecimal encoding must have an even number of characters");
		}
		int resultLen = len >>> 1;
		byte[] result = new byte[resultLen];
		int strPos = off;
		for (int i = 0; i < resultLen; ++i) {
			byte b1 = Lookup(str[strPos++]);
			byte b2 = Lookup(str[strPos++]);
			int n = ((sbyte)b1 << 4) | (sbyte)b2;
			if (n < 0) {
				throw new System.IO.IOException("invalid characters encountered in Hex string");
			}
			result[i] = (byte)n;
		}
		return result;
	}

	private byte Lookup(int c) {
		// anything outside the table, a non-ASCII character or a negative byte, is invalid
		return (c >= 0 && c < decodingTable.Length) ? decodingTable[c] : unchecked((byte)(0xff));
	}
}
