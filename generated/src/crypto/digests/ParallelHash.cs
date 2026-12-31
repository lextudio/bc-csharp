namespace Org.BouncyCastle.Crypto.Digests;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using CryptoServicePurpose = Org.BouncyCastle.Crypto.CryptoServicePurpose;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using IXof = Org.BouncyCastle.Crypto.IXof;
using Strings = Org.BouncyCastle.Utilities.Strings;

/// <summary>
/// ParallelHash - a hash designed  to  support the efficient hashing of very long strings, by taking advantage
/// of the parallelism available in modern processors with an optional XOF mode.
/// </summary>
/// <remarks>
/// From NIST Special Publication 800-185 - SHA-3 Derived Functions:cSHAKE, KMAC, TupleHash and ParallelHash
/// </remarks>
public partial class ParallelHash : IXof, IDigest {
	private static readonly byte[] N_PARALLEL_HASH = Strings.ToByteArray("ParallelHash");

	private readonly CShakeDigest cshake;

	private readonly CShakeDigest compressor;

	private readonly int bitLength;

	private readonly int outputLength;

	private readonly int B;

	private readonly byte[] buffer;

	private readonly byte[] compressorBuffer;

	private bool firstOutput;

	private int nCount;

	private int bufOff;

	private readonly CryptoServicePurpose purpose;

	/// <summary>Base constructor.</summary>
	/// <param name="bitLength">security strength (bits) of the underlying SHAKE function, 128 or 256.</param>
	/// <param name="S">the customization string - available for local use.</param>
	/// <param name="B">the blocksize (in bytes) for hashing.</param>
	public ParallelHash(int bitLength, byte[] S, int B) : this(bitLength, S, B, bitLength * 2, CryptoServicePurpose.Any) {
	}

	public ParallelHash(int bitLength, byte[] S, int B, int outputSize) : this(bitLength, S, B, outputSize, CryptoServicePurpose.Any) {
	}

	public ParallelHash(int bitLength, byte[] S, int B, int outputSize, CryptoServicePurpose purpose) {
		if (B <= 0) {
			throw new System.ArgumentException("block size should be greater than 0");
		}
		this.cshake = new CShakeDigest(bitLength, N_PARALLEL_HASH, S);
		this.compressor = new CShakeDigest(bitLength, new byte[0], new byte[0]);
		this.bitLength = bitLength;
		this.B = B;
		this.outputLength = (outputSize + 7) / 8;
		this.buffer = new byte[B];
		this.compressorBuffer = new byte[bitLength * 2 / 8];
		this.purpose = purpose;
		CryptoServicesRegistrar.CheckConstraints(Utils.GetDefaultProperties(this, bitLength, purpose));
		Reset();
	}

	public ParallelHash(ParallelHash source) {
		this.cshake = new CShakeDigest(source.cshake);
		this.compressor = new CShakeDigest(source.compressor);
		this.bitLength = source.bitLength;
		this.B = source.B;
		this.outputLength = source.outputLength;
		this.buffer = Arrays.Clone(source.buffer);
		this.compressorBuffer = Arrays.Clone(source.compressorBuffer);
		this.purpose = source.purpose;
		this.firstOutput = source.firstOutput;
		this.nCount = source.nCount;
		this.bufOff = source.bufOff;
		CryptoServicesRegistrar.CheckConstraints(Utils.GetDefaultProperties(this, bitLength, purpose));
	}

	public virtual string AlgorithmName {
		get {
			return "ParallelHash" + cshake.AlgorithmName.Substring(6);
		}
	}

	public virtual int ByteLength {
		get {
			return cshake.ByteLength;
		}
	}

	public virtual int GetDigestSize() {
		return outputLength;
	}

	public virtual void Update(byte @in) {
		buffer[bufOff++] = @in;
		if (bufOff == buffer.Length) {
			Compress();
		}
	}

	public virtual void BlockUpdate(byte[] @in, int inOff, int len) {
		len = JavaMath.Max(0, len);
		//
		// fill the current word
		//
		int i = 0;
		if (bufOff != 0) {
			while (i < len && bufOff != buffer.Length) {
				buffer[bufOff++] = @in[inOff + i++];
			}
			if (bufOff == buffer.Length) {
				Compress();
			}
		}
		if (i < len) {
			while (len - i >= B) {
				Compress(@in, inOff + i, B);
				i += B;
			}
		}
		while (i < len) {
			Update(@in[inOff + i++]);
		}
	}

	private void Compress() {
		Compress(buffer, 0, bufOff);
		bufOff = 0;
	}

	private void Compress(byte[] buf, int offSet, int len) {
		compressor.BlockUpdate(buf, offSet, len);
		compressor.OutputFinal(compressorBuffer, 0, compressorBuffer.Length);
		cshake.BlockUpdate(compressorBuffer, 0, compressorBuffer.Length);
		nCount++;
	}

	private void WrapUp(int outputSize) {
		if (bufOff != 0) {
			Compress();
		}
		byte[] nOut = XofUtilities.RightEncode(nCount);
		byte[] encOut = XofUtilities.RightEncode(outputSize * 8L);
		cshake.BlockUpdate(nOut, 0, nOut.Length);
		cshake.BlockUpdate(encOut, 0, encOut.Length);
		firstOutput = false;
	}

	public virtual int DoFinal(byte[] @out, int outOff) {
		if (firstOutput) {
			WrapUp(outputLength);
		}
		int rv = cshake.OutputFinal(@out, outOff, GetDigestSize());
		Reset();
		return rv;
	}

	/// <summary>Output the results of the final calculation for this digest to outLen number of bytes.</summary>
	/// <param name="out">output array to write the output bytes to.</param>
	/// <param name="outOff">offset to start writing the bytes at.</param>
	/// <param name="outLen">the number of output bytes requested.</param>
	/// <returns>the number of bytes written</returns>
	/// <remarks>
	/// The requested output length is the L parameter bound into the calculation, so the result is
	/// ParallelHash(X, B, outLen * 8, S) as defined in NIST SP 800-185 section 6.3, rather than the
	/// first outLen bytes of the digest produced at this object's configured output size. Section
	/// 6.1 requires this: "Changing any input parameter to ParallelHash, even the requested output
	/// length, will result in unrelated output."
	/// </remarks>
	public virtual int OutputFinal(byte[] @out, int outOff, int outLen) {
		if (firstOutput) {
			WrapUp(outLen);
		}
		int rv = cshake.OutputFinal(@out, outOff, outLen);
		Reset();
		return rv;
	}

	public virtual int Output(byte[] @out, int outOff, int outLen) {
		if (firstOutput) {
			WrapUp(0);
		}
		return cshake.Output(@out, outOff, outLen);
	}

	public virtual void Reset() {
		cshake.Reset();
		Arrays.Clear(buffer);
		byte[] hdr = XofUtilities.LeftEncode(B);
		cshake.BlockUpdate(hdr, 0, hdr.Length);
		nCount = 0;
		bufOff = 0;
		firstOutput = true;
	}
}
