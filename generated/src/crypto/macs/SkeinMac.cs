namespace Org.BouncyCastle.Crypto.Macs;

using Org.BouncyCastle.Sharpen;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IMac = Org.BouncyCastle.Crypto.IMac;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using SkeinEngine = Org.BouncyCastle.Crypto.Digests.SkeinEngine;
using SkeinParameters = Org.BouncyCastle.Crypto.Parameters.SkeinParameters;

/*
 * Implementation of the Skein parameterised MAC function in 256, 512 and 1024 bit block sizes,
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
public partial class SkeinMac : IMac {
	/*
	 * 256 bit block size - Skein MAC-256
	 */
	public const int SKEIN_256 = SkeinEngine.SKEIN_256;

	/*
	 * 512 bit block size - Skein MAC-512
	 */
	public const int SKEIN_512 = SkeinEngine.SKEIN_512;

	/*
	 * 1024 bit block size - Skein MAC-1024
	 */
	public const int SKEIN_1024 = SkeinEngine.SKEIN_1024;

	private SkeinEngine engine;

	/*
	 * Constructs a Skein MAC with an internal state size and output size.
	 *
	 * @param stateSizeBits  the internal state size in bits - one of {@link #SKEIN_256}, {@link #SKEIN_512} or
	 *                       {@link #SKEIN_1024}.
	 * @param digestSizeBits the output/MAC size to produce in bits, which must be an integral number of bytes.
	 */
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

	/*
	 * Initialises the Skein digest with the provided parameters.<br>
	 * See {@link SkeinParameters} for details on the parameterisation of the Skein hash function.
	 *
	 * @param params an instance of {@link SkeinParameters} or {@link KeyParameter}.
	 */
	public virtual void Init(ICipherParameters @params) {
		SkeinParameters skeinParameters;
		if (@params is SkeinParameters) {
			skeinParameters = (SkeinParameters)@params;
		}
		else if (@params is KeyParameter) {
			skeinParameters = (new SkeinParameters.Builder()).SetKey(((KeyParameter)@params).GetKey()).Build();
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
