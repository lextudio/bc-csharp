namespace Org.BouncyCastle.Crypto.Macs;

using Org.BouncyCastle.Sharpen;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IMac = Org.BouncyCastle.Crypto.IMac;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using SkeinEngine = Org.BouncyCastle.Crypto.Digests.SkeinEngine;
using SkeinParameters = Org.BouncyCastle.Crypto.Parameters.SkeinParameters;
using ThreefishEngine = Org.BouncyCastle.Crypto.Engines.ThreefishEngine;

/// <summary>
/// Implementation of the Skein parameterised MAC function in 256, 512 and 1024 bit block sizes,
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
public partial class SkeinMac : IMac {
	/// <summary>256 bit block size - Skein MAC-256</summary>
	public const int Skein256 = SkeinEngine.SKEIN_256;

	/// <summary>512 bit block size - Skein MAC-512</summary>
	public const int Skein512 = SkeinEngine.SKEIN_512;

	/// <summary>1024 bit block size - Skein MAC-1024</summary>
	public const int Skein1024 = SkeinEngine.SKEIN_1024;

	private SkeinEngine engine;

	/// <summary>Constructs a Skein MAC with an internal state size and output size.</summary>
	/// <param name="stateSizeBits">
	/// the internal state size in bits - one of <see cref="SkeinMac.Skein256"/>, <see cref="SkeinMac.Skein512"/> or
	///                       <see cref="SkeinMac.Skein1024"/>.
	/// </param>
	/// <param name="digestSizeBits">the output/MAC size to produce in bits, which must be an integral number of bytes.</param>
	public SkeinMac(int stateSizeBits, int digestSizeBits) {
		this.engine = new SkeinEngine(stateSizeBits, digestSizeBits);
	}

	public SkeinMac(SkeinMac mac) {
		this.engine = new SkeinEngine(mac.engine);
	}

	public virtual string AlgorithmName {
		get {
			return "Skein-MAC-" + (engine.BlockSize * 8) + "-" + (engine.OutputSize * 8);
		}
	}

	/// <summary>
	/// Initialises the Skein digest with the provided parameters.
	/// See <see cref="SkeinParameters"/> for details on the parameterisation of the Skein hash function.
	/// </summary>
	/// <param name="params">an instance of <see cref="SkeinParameters"/> or <see cref="KeyParameter"/>.</param>
	public virtual void Init(ICipherParameters @params) {
		SkeinParameters skeinParameters;
		if (@params is SkeinParameters) {
			skeinParameters = (SkeinParameters)@params;
		}
		else if (@params is KeyParameter) {
			skeinParameters = (new SkeinParameters.Builder()).SetKey(((KeyParameter)@params).Key).Build();
		}
		else {
			throw new System.ArgumentException("Invalid parameter passed to Skein MAC init - " + @params.GetType().GetName());
		}
		if (skeinParameters.GetKey() == null) {
			throw new System.ArgumentException("Skein MAC requires a key parameter.");
		}
		engine.Init(skeinParameters);
	}

	public virtual int GetMacSize() {
		return engine.OutputSize;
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
