namespace Org.BouncyCastle.Crypto.Utilities;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using Strings = Org.BouncyCastle.Utilities.Strings;

/// <summary>A Buffer for dealing with SSH key products.</summary>
public partial class SshBuffer {
	private readonly byte[] buffer;

	private int pos = 0;

	internal SshBuffer(byte[] magic, byte[] buffer) {
		this.buffer = buffer;
		for (int i = 0; i != magic.Length; i++) {
			if (magic[i] != buffer[i]) {
				throw new System.ArgumentException("magic-number incorrect");
			}
		}
		pos += magic.Length;
	}

	internal SshBuffer(byte[] buffer) {
		this.buffer = buffer;
	}

	internal virtual int ReadU32() {
		if (pos > (buffer.Length - 4)) {
			throw new System.ArgumentException("4 bytes for U32 exceeds buffer.");
		}
		int result = Pack.BigEndianToInt(buffer, pos);
		pos += 4;
		return result;
	}

	internal virtual string ReadString() {
		return Strings.FromByteArray(ReadBlock());
	}

	internal virtual byte[] ReadBlock() {
		int len = ReadU32();
		if (len == 0) {
			return new byte[0];
		}
		if (len < 0 || len > buffer.Length - pos) {
			throw new System.ArgumentException("not enough data for block");
		}
		int start = pos;
		pos += len;
		return Arrays.CopyOfRange(buffer, start, pos);
	}

	internal virtual void SkipBlock() {
		int len = ReadU32();
		if (len < 0 || len > buffer.Length - pos) {
			throw new System.ArgumentException("not enough data for block");
		}
		pos += len;
	}

	internal virtual byte[] ReadRawBytes(int len) {
		if (len < 0 || len > buffer.Length - pos) {
			throw new System.ArgumentException("not enough data for raw read");
		}
		int start = pos;
		pos += len;
		return Arrays.CopyOfRange(buffer, start, pos);
	}

	internal virtual byte[] ReadPaddedBlock() {
		return ReadPaddedBlock(8);
	}

	internal virtual byte[] ReadPaddedBlock(int blockSize) {
		int len = ReadU32();
		if (len == 0) {
			return new byte[0];
		}
		if (len < 0 || len > buffer.Length - pos) {
			throw new System.ArgumentException("not enough data for block");
		}
		int align = len % blockSize;
		if (0 != align) {
			throw new System.ArgumentException("missing padding");
		}
		int start = pos;
		pos += len;
		int end = pos;
		if (len > 0) {
			// TODO If encryption is supported, should be constant-time
			int lastByte = buffer[pos - 1] & 0xFF;
			if (0 < lastByte && lastByte < blockSize) {
				int padCount = lastByte;
				end -= padCount;
				for (int i = 1, padPos = end; i <= padCount; ++i, ++padPos) {
					if (i != (buffer[padPos] & 0xFF)) {
						throw new System.ArgumentException("incorrect padding");
					}
				}
			}
		}
		return Arrays.CopyOfRange(buffer, start, end);
	}

	internal virtual BigInteger ReadBigNumPositive() {
		int len = ReadU32();
		if (len < 0 || len > buffer.Length - pos) {
			throw new System.ArgumentException("not enough data for big num");
		}
		int start = pos;
		pos += len;
		byte[] d = Arrays.CopyOfRange(buffer, start, pos);
		return new BigInteger(1, d);
	}

	internal virtual byte[] GetBuffer() {
		return Arrays.Clone(buffer);
	}

	internal virtual bool HasRemaining() {
		return pos < buffer.Length;
	}

	/// <summary>
	/// Validate that any bytes remaining in the buffer form the OpenSSH key padding sequence
	/// (1, 2, 3, ...). Used after decrypting an <c>openssh-key-v1</c> private block, whose
	/// plaintext is padded to the cipher block size before encryption.
	/// </summary>
	internal virtual void CheckTrailingPadding() {
		for (int n = 1; pos < buffer.Length; ++n, ++pos) {
			if ((buffer[pos] & 0xFF) != n) {
				throw new System.ArgumentException("incorrect padding");
			}
		}
	}
}
