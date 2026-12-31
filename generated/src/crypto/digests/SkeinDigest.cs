namespace Org.BouncyCastle.Crypto.Digests;

using Org.BouncyCastle.Sharpen;
using CryptoServicePurpose = Org.BouncyCastle.Crypto.CryptoServicePurpose;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using IExtendedDigest = Org.BouncyCastle.Crypto.IExtendedDigest;
using IMemoable = Org.BouncyCastle.Utilities.IMemoable;
using SkeinParameters = Org.BouncyCastle.Crypto.Parameters.SkeinParameters;
using ThreefishEngine = Org.BouncyCastle.Crypto.Engines.ThreefishEngine;

/// <summary>
/// Implementation of the Skein parameterised hash function in 256, 512 and 1024 bit block sizes,
/// based on the <see cref="ThreefishEngine">Threefish</see> tweakable block cipher.
/// </summary>
/// <seealso cref="SkeinEngine"/>
/// <seealso cref="SkeinParameters"/>
/// <remarks>
/// <para>
/// This is the 1.3 version of Skein defined in the Skein hash function submission to the NIST SHA-3
/// competition in October 2010.
/// </para><para>
/// Skein was designed by Niels Ferguson - Stefan Lucks - Bruce Schneier - Doug Whiting - Mihir
/// Bellare - Tadayoshi Kohno - Jon Callas - Jesse Walker.</para>
/// </remarks>
public partial class SkeinDigest : IExtendedDigest, IMemoable {
	/// <summary>256 bit block size - Skein-256</summary>
	public const int Skein256 = SkeinEngine.SKEIN_256;

	/// <summary>512 bit block size - Skein-512</summary>
	public const int Skein512 = SkeinEngine.SKEIN_512;

	/// <summary>1024 bit block size - Skein-1024</summary>
	public const int Skein1024 = SkeinEngine.SKEIN_1024;

	private readonly CryptoServicePurpose purpose;

	private SkeinEngine engine;

	/// <summary>Constructs a Skein digest with an internal state size and output size.</summary>
	/// <param name="stateSizeBits">
	/// the internal state size in bits - one of <see cref="SkeinDigest.Skein256"/>, <see cref="SkeinDigest.Skein512"/> or
	///                       <see cref="SkeinDigest.Skein1024"/>.
	/// </param>
	/// <param name="digestSizeBits">
	/// the output/digest size to produce in bits, which must be an integral number of
	///                       bytes.
	/// </param>
	public SkeinDigest(int stateSizeBits, int digestSizeBits) : this(stateSizeBits, digestSizeBits, CryptoServicePurpose.Any) {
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

	public virtual int ByteLength {
		get {
			return engine.BlockSize;
		}
	}

	/// <summary>
	/// Optionally initialises the Skein digest with the provided parameters.
	/// See <see cref="SkeinParameters"/> for details on the parameterisation of the Skein hash function.
	/// </summary>
	/// <param name="params">the parameters to apply to this engine, or <c>null</c> to use no parameters.</param>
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
