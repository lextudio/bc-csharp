namespace Org.BouncyCastle.Crypto.Agreement.Kdf;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using DataLengthException = Org.BouncyCastle.Crypto.DataLengthException;
using IDerivationParameters = Org.BouncyCastle.Crypto.IDerivationParameters;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using IDigestDerivationFunction = Org.BouncyCastle.Crypto.IDigestDerivationFunction;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

/*
 * BSI Key Derivation Function for Session Keys (see BSI-TR-03111 Section 4.3.3)
 */
public partial class GskkfdGenerator : IDigestDerivationFunction {
	private readonly IDigest digest;

	private byte[] z;

	private int counter;

	private byte[] r;

	private byte[] buf;

	public GskkfdGenerator(IDigest digest) {
		this.digest = digest;
		this.buf = new byte[digest.GetDigestSize()];
	}

	public virtual IDigest Digest {
		get {
			return digest;
		}
	}

	public virtual void Init(IDerivationParameters param) {
		if (param is GskkdfParameters) {
			this.z = ((GskkdfParameters)param).GetZ();
			this.counter = ((GskkdfParameters)param).GetStartCounter();
			this.r = ((GskkdfParameters)param).GetNonce();
		}
		else {
			throw new System.ArgumentException("unkown parameters type");
		}
	}

	public virtual int GenerateBytes(byte[] @out, int outOff, int len) {
		if (outOff + len > @out.Length) {
			throw new DataLengthException("output buffer too small");
		}
		digest.BlockUpdate(z, 0, z.Length);
		byte[] c = Pack.IntToBigEndian(counter++);
		digest.BlockUpdate(c, 0, c.Length);
		if (r != null) {
			digest.BlockUpdate(r, 0, r.Length);
		}
		digest.DoFinal(buf, 0);
		JavaSystem.Arraycopy(buf, 0, @out, outOff, len);
		Arrays.Clear(buf);
		return len;
	}
}
