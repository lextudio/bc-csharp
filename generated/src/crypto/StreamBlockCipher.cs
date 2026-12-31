namespace Org.BouncyCastle.Crypto;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// A parent class for block cipher modes that do not require block aligned data to be processed, but can function in
/// a streaming mode.
/// </summary>
public abstract partial class StreamBlockCipher : DefaultMultiBlockCipher, IStreamCipher {
	private readonly IBlockCipher cipher;

	protected StreamBlockCipher(IBlockCipher cipher) {
		this.cipher = cipher;
	}

	/// <summary>return the underlying block cipher that we are wrapping.</summary>
	/// <returns>the underlying block cipher that we are wrapping.</returns>
	public virtual IBlockCipher GetUnderlyingCipher() {
		return cipher;
	}

	public byte ReturnByte(byte @in) {
		return CalculateByte(@in);
	}

	public virtual void ProcessBytes(byte[] @in, int inOff, int len, byte[] @out, int outOff) {
		if (inOff + len > @in.Length) {
			throw new DataLengthException("input buffer too small");
		}
		if (outOff + len > @out.Length) {
			throw new OutputLengthException("output buffer too short");
		}
		// output overlapping the input from ahead of it would overwrite input not yet read, so the input is first moved to where the output goes
		if (@in == @out && inOff < outOff && outOff - inOff < len) {
			JavaSystem.Arraycopy(@in, inOff, @out, outOff, len);
			inOff = outOff;
		}
		int inStart = inOff;
		int inEnd = inOff + len;
		int outStart = outOff;
		while (inStart < inEnd) {
			@out[outStart++] = CalculateByte(@in[inStart++]);
		}
	}

	protected internal abstract byte CalculateByte(byte b);
}
