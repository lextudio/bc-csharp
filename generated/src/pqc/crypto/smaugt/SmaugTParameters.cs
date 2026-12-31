namespace Org.BouncyCastle.Pqc.Crypto.Smaugt;

using Org.BouncyCastle.Sharpen;
using IKemParameters = Org.BouncyCastle.Pqc.Crypto.IKemParameters;

/// <summary>
/// Parameter set for the SMAUG-T post-quantum key encapsulation mechanism
/// (Module-Lizard / MLWE+MLWR, SMAUG-T v1.2.0 reference specification). The
/// four submission variants are exposed as the <see cref="SmaugTParameters.smaugt_mode1"/>,
/// <see cref="SmaugTParameters.smaugt_mode3"/> and <see cref="SmaugTParameters.smaugt_mode5"/> constants (NIST security
/// categories 1/3/5) and <see cref="SmaugTParameters.smaugt_modet"/> (TiMER, the bandwidth-optimised
/// variant using the D2 encoding).
/// </summary>
public partial class SmaugTParameters : IKemParameters {
	internal const int MODE1 = 0;

	internal const int MODE3 = 1;

	internal const int MODE5 = 2;

	internal const int MODET = 3;

	public static readonly SmaugTParameters smaugt_mode1 = new SmaugTParameters("smaugt-mode1", MODE1, 256);

	public static readonly SmaugTParameters smaugt_mode3 = new SmaugTParameters("smaugt-mode3", MODE3, 256);

	public static readonly SmaugTParameters smaugt_mode5 = new SmaugTParameters("smaugt-mode5", MODE5, 256);

	public static readonly SmaugTParameters smaugt_modet = new SmaugTParameters("smaugt-modet", MODET, 256);

	private readonly string name;

	private readonly int mode;

	private readonly int defaultKeySize;

	private readonly SmaugTEngine engine;

	private SmaugTParameters(string name, int mode, int defaultKeySize) {
		this.name = name;
		this.mode = mode;
		this.defaultKeySize = defaultKeySize;
		this.engine = new SmaugTEngine(mode);
	}

	public virtual string Name {
		get {
			return name;
		}
	}

	public virtual int SessionKeySize {
		get {
			return defaultKeySize;
		}
	}

	/// <summary>
	/// Return the size in bytes of an encapsulation produced for this parameter set. The engine that
	/// knows it is package private, so this is the only way the encapsulating side - which holds a
	/// public key and no extractor - can obtain it.
	/// </summary>
	public virtual int EncapsulationLength {
		get {
			return engine.GetCipherTextBytes();
		}
	}

	internal virtual int GetMode() {
		return mode;
	}

	/// <summary>
	/// Return the engine for this parameter set. One instance is shared by every caller for the life
	/// of the JVM, so SmaugTEngine must stay immutable - see its class javadoc.
	/// </summary>
	internal virtual SmaugTEngine GetEngine() {
		return engine;
	}
}
