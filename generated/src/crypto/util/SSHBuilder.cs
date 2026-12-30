namespace Org.BouncyCastle.Crypto.Utilities;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using Strings = Org.BouncyCastle.Utilities.Strings;

internal partial class SshBuilder {
	private readonly ByteArrayOutputStream bos = new ByteArrayOutputStream();

	public virtual void U32(uint value) {
		int value_ = unchecked((int)(value));
		bos.Write((value_ >>> 24) & 0xFF);
		bos.Write((value_ >>> 16) & 0xFF);
		bos.Write((value_ >>> 8) & 0xFF);
		bos.Write(value_ & 0xFF);
	}

	public virtual void WriteBigNum(BigInteger n) {
		WriteBlock(n.ToByteArray());
	}

	public virtual void WriteBlock(byte[] value) {
		U32(unchecked((uint)(value.Length)));
		try {
			bos.Write(value);
		}
		catch (System.IO.IOException e) {
			throw new System.InvalidOperationException(e.Message, e);
		}
	}

	public virtual void WriteBytes(byte[] value) {
		try {
			bos.Write(value);
		}
		catch (System.IO.IOException e) {
			throw new System.InvalidOperationException(e.Message, e);
		}
	}

	public virtual void WriteString(string str) {
		WriteBlock(Strings.ToByteArray(str));
	}

	public virtual byte[] GetBytes() {
		return bos.ToByteArray();
	}

	public virtual byte[] GetPaddedBytes() {
		return GetPaddedBytes(8);
	}

	public virtual byte[] GetPaddedBytes(int blockSize) {
		int align = bos.Size() % blockSize;
		if (0 != align) {
			int padCount = blockSize - align;
			for (int i = 1; i <= padCount; ++i) {
				bos.Write(i);
			}
		}
		return bos.ToByteArray();
	}
}
