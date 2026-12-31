namespace Org.BouncyCastle.Crypto.Generators;

using Org.BouncyCastle.Sharpen;
using DataLengthException = Org.BouncyCastle.Crypto.DataLengthException;
using IDerivationParameters = Org.BouncyCastle.Crypto.IDerivationParameters;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using IDigestDerivationFunction = Org.BouncyCastle.Crypto.IDigestDerivationFunction;
using Iso18033KdfParameters = Org.BouncyCastle.Crypto.Parameters.Iso18033KdfParameters;
using KdfParameters = Org.BouncyCastle.Crypto.Parameters.KdfParameters;
using OutputLengthException = Org.BouncyCastle.Crypto.OutputLengthException;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

/// <summary>
/// Basic KDF generator for derived keys and ivs as defined by IEEE P1363a/ISO
/// 18033
/// This implementation is based on ISO 18033/P1363a.
/// </summary>
public partial class BaseKdfBytesGenerator : IDigestDerivationFunction {
	private int counterStart;

	private IDigest digest;

	private byte[] shared;

	private byte[] iv;

	/// <summary>Construct a KDF Parameters generator.</summary>
	/// <param name="counterStart">value of counter.</param>
	/// <param name="digest">the digest to be used as the source of derived keys.</param>
	protected BaseKdfBytesGenerator(int counterStart, IDigest digest) {
		this.counterStart = counterStart;
		this.digest = digest;
	}

	public virtual void Init(IDerivationParameters param) {
		if (param is KdfParameters) {
			KdfParameters p = (KdfParameters)param;
			shared = p.SharedSecret;
			iv = p.IV;
		}
		else if (param is Iso18033KdfParameters) {
			Iso18033KdfParameters p = (Iso18033KdfParameters)param;
			shared = p.Seed;
			iv = null;
		}
		else {
			throw new System.ArgumentException("KDF parameters required for generator");
		}
	}

	/// <summary>return the underlying digest.</summary>
	public virtual IDigest Digest {
		get {
			return digest;
		}
	}

	/// <summary>
	/// fill len bytes of the output buffer with bytes generated from the
	/// derivation function.
	/// </summary>
	/// <exception cref="DataLengthException">if the out buffer is too small.</exception>
	/// <remarks>Throws <c>IllegalArgumentException</c> if the size of the request will cause an overflow.</remarks>
	public virtual int GenerateBytes(byte[] @out, int outOff, int len) {
		if ((@out.Length - len) < outOff) {
			throw new OutputLengthException("output buffer too small");
		}
		digest.Reset();
		int outputLength = len;
		int digestSize = digest.GetDigestSize();
		// NOTE: This limit isn't reachable for current array lengths
		if (outputLength > ((1L << 32) - 1) * digestSize) {
			throw new System.ArgumentException("Output length too large");
		}
		int counter32 = counterStart;
		byte[] C = new byte[4];
		while (len > 0) {
			Pack.IntToBigEndian(counter32, C);
			digest.BlockUpdate(shared, 0, shared.Length);
			digest.BlockUpdate(C, 0, 4);
			if (iv != null) {
				digest.BlockUpdate(iv, 0, iv.Length);
			}
			if (len < digestSize) {
				byte[] tmp = new byte[digestSize];
				digest.DoFinal(tmp, 0);
				JavaSystem.Arraycopy(tmp, 0, @out, outOff, len);
				break;
			}
			digest.DoFinal(@out, outOff);
			outOff += digestSize;
			len -= digestSize;
			++counter32;
		}
		return outputLength;
	}
}
