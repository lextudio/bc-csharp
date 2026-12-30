namespace Org.BouncyCastle.Crypto.Digests;

using Org.BouncyCastle.Sharpen;
using CryptoServicePurpose = Org.BouncyCastle.Crypto.CryptoServicePurpose;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using IExtendedDigest = Org.BouncyCastle.Crypto.IExtendedDigest;
using IMemoable = Org.BouncyCastle.Utilities.IMemoable;
using SkeinParameters = Org.BouncyCastle.Crypto.Parameters.SkeinParameters;

/*
 * Implementation of the Skein parameterised hash function in 256, 512 and 1024 bit block sizes,
 * based on the {@link ThreefishEngine Threefish} tweakable block cipher.
 * <p>
 * This is the 1.3 version of Skein defined in the Skein hash function submission to the NIST SHA-3
 * competition in October 2010.
 * <p>
 * Skein was designed by Niels Ferguson - Stefan Lucks - Bruce Schneier - Doug Whiting - Mihir
 * Bellare - Tadayoshi Kohno - Jon Callas - Jesse Walker.
 *
 * @see SkeinEngine
 * @see SkeinParameters
 */
public partial class SkeinDigest : IExtendedDigest, IMemoable {
	/*
	 * 256 bit block size - Skein-256
	 */
	public const int SKEIN_256 = SkeinEngine.SKEIN_256;

	/*
	 * 512 bit block size - Skein-512
	 */
	public const int SKEIN_512 = SkeinEngine.SKEIN_512;

	/*
	 * 1024 bit block size - Skein-1024
	 */
	public const int SKEIN_1024 = SkeinEngine.SKEIN_1024;

	private readonly CryptoServicePurpose purpose;

	private SkeinEngine engine;

	/*
	 * Constructs a Skein digest with an internal state size and output size.
	 *
	 * @param stateSizeBits  the internal state size in bits - one of {@link #SKEIN_256}, {@link #SKEIN_512} or
	 *                       {@link #SKEIN_1024}.
	 * @param digestSizeBits the output/digest size to produce in bits, which must be an integral number of
	 *                       bytes.
	 */
	public SkeinDigest(int stateSizeBits, int digestSizeBits) : this(stateSizeBits, digestSizeBits, CryptoServicePurpose.ANY) {
	}

	public SkeinDigest(int stateSizeBits, int digestSizeBits, CryptoServicePurpose purpose) {
		this.engine = new SkeinEngine(stateSizeBits, digestSizeBits);
		this.purpose = purpose;
		Init(null);
		CryptoServicesRegistrar.CheckConstraints(Utils.GetDefaultProperties(this, GetDigestSize() * 4, purpose));
	}

	public SkeinDigest(SkeinDigest digest) {
		this.engine = new SkeinEngine(digest.engine);
		this.purpose = digest.purpose;
		CryptoServicesRegistrar.CheckConstraints(Utils.GetDefaultProperties(this, digest.GetDigestSize() * 4, purpose));
	}

	public virtual void Reset(IMemoable other) {
		SkeinDigest d = (SkeinDigest)other;
		engine.Reset(d.engine);
	}

	public virtual IMemoable Copy() {
		return new SkeinDigest(this);
	}

	public virtual string AlgorithmName {
		get {
			return "Skein-" + (engine.BlockSize * 8) + "-" + (engine.OutputSize * 8);
		}
	}

	public virtual int GetDigestSize() {
		return engine.OutputSize;
	}

	public virtual int GetByteLength() {
		return engine.BlockSize;
	}

	/*
	 * Optionally initialises the Skein digest with the provided parameters.<br>
	 * See {@link SkeinParameters} for details on the parameterisation of the Skein hash function.
	 *
	 * @param params the parameters to apply to this engine, or <code>null</code> to use no parameters.
	 */
	public virtual void Init(SkeinParameters @params) {
		engine.Init(@params);
	}

	public virtual void Reset() {
		engine.Reset();
	}

	public virtual void Update(byte @in) {
		engine.Update(@in);
	}

	public virtual void BlockUpdate(byte[] @in, int inOff, int len) {
		engine.BlockUpdate(@in, inOff, len);
	}

	public virtual int DoFinal(byte[] @out, int outOff) {
		return engine.DoFinal(@out, outOff);
	}
}
