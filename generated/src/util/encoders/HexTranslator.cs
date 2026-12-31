namespace Org.BouncyCastle.Utilities.Encoders;

using Org.BouncyCastle.Sharpen;

/// <summary>Converters for going from hex to binary and back. Note: this class assumes ASCII processing.</summary>
public partial class HexTranslator : ITranslator {
	private static readonly byte[] hexTable = new byte[] { unchecked((byte)('0')), unchecked((byte)('1')), unchecked((byte)('2')), unchecked((byte)('3')), unchecked((byte)('4')), unchecked((byte)('5')), unchecked((byte)('6')), unchecked((byte)('7')), unchecked((byte)('8')), unchecked((byte)('9')), unchecked((byte)('a')), unchecked((byte)('b')), unchecked((byte)('c')), unchecked((byte)('d')), unchecked((byte)('e')), unchecked((byte)('f')) };

	/// <summary>
	/// size of the output block on encoding produced by getDecodedBlockSize()
	/// bytes.
	/// </summary>
	public virtual int EncodedBlockSize {
		get {
			return 2;
		}
	}

	public virtual int Encode(byte[] @in, int inOff, int length, byte[] @out, int outOff) {
		for (int i = 0, j = 0; i < length; i++, j += 2) {
			@out[outOff + j] = hexTable[((sbyte)@in[inOff] >> 4) & 0x0f];
			@out[outOff + j + 1] = hexTable[@in[inOff] & 0x0f];
			inOff++;
		}
		return length * 2;
	}

	/// <summary>
	/// size of the output block on decoding produced by getEncodedBlockSize()
	/// bytes.
	/// </summary>
	public virtual int DecodedBlockSize {
		get {
			return 1;
		}
	}

	public virtual int Decode(byte[] @in, int inOff, int length, byte[] @out, int outOff) {
		int halfLength = length / 2;
		byte left;
		byte right;
		for (int i = 0; i < halfLength; i++) {
			left = @in[inOff + i * 2];
			right = @in[inOff + i * 2 + 1];
			if ((sbyte)left < (sbyte)(unchecked((byte)('a')))) {
				@out[outOff] = (byte)(((sbyte)left - '0') << 4);
			}
			else {
				@out[outOff] = (byte)(((sbyte)left - 'a' + 10) << 4);
			}
			if ((sbyte)right < (sbyte)(unchecked((byte)('a')))) {
				@out[outOff] += (byte)((sbyte)right - '0');
			}
			else {
				@out[outOff] += (byte)((sbyte)right - 'a' + 10);
			}
			outOff++;
		}
		return halfLength;
	}
}
