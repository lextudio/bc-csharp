namespace Org.BouncyCastle.Pqc.Crypto.Sqisign;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// Parameter sets for SQIsign (Short Quaternion and Isogeny Signature) version 3.0, the NIST PQC
/// additional-signatures candidate based on isogenies of supersingular elliptic curves. The three parameter sets
/// are those of the reference implementation for NIST security categories I, III and V, named here by level; the
/// reference implementation names them by their prime:
/// </summary>
/// <remarks>
/// <list type="bullet">
/// <item><description><c>sqisign_lvl1</c>: p324_3, p = 3 * 2^324 - 1;</description></item>
/// <item><description><c>sqisign_lvl3</c>: p500_27, p = 27 * 2^500 - 1;</description></item>
/// <item><description><c>sqisign_lvl5</c>: p664_17, p = 17 * 2^664 - 1.</description></item>
/// </list>
/// <para>
/// Byte sizes are taken from <c>src/nistapi/&lt;prime&gt;/api.h</c> of the reference C implementation.
/// </para>
/// </remarks>
public partial class SQIsignParameters {
	public static readonly SQIsignParameters sqisign_lvl1 = new SQIsignParameters("sqisign_lvl1", 1, PrecompP324.PUBLICKEY_BYTES, PrecompP324.SECRETKEY_BYTES, PrecompP324.SIGNATURE_BYTES);

	public static readonly SQIsignParameters sqisign_lvl3 = new SQIsignParameters("sqisign_lvl3", 3, PrecompP500.PUBLICKEY_BYTES, PrecompP500.SECRETKEY_BYTES, PrecompP500.SIGNATURE_BYTES);

	public static readonly SQIsignParameters sqisign_lvl5 = new SQIsignParameters("sqisign_lvl5", 5, PrecompP664.PUBLICKEY_BYTES, PrecompP664.SECRETKEY_BYTES, PrecompP664.SIGNATURE_BYTES);

	private readonly string name;

	private readonly int level;

	private readonly int publicKeyBytes;

	private readonly int secretKeyBytes;

	private readonly int signatureBytes;

	private SQIsignParameters(string name, int level, int publicKeyBytes, int secretKeyBytes, int signatureBytes) {
		this.name = name;
		this.level = level;
		this.publicKeyBytes = publicKeyBytes;
		this.secretKeyBytes = secretKeyBytes;
		this.signatureBytes = signatureBytes;
	}

	public virtual string Name {
		get {
			return name;
		}
	}

	public virtual int PublicKeyLength {
		get {
			return publicKeyBytes;
		}
	}

	public virtual int PrivateKeyLength {
		get {
			return secretKeyBytes;
		}
	}

	public virtual int SignatureLength {
		get {
			return signatureBytes;
		}
	}

	/// <summary>The engine of this parameter set, built the first time any caller asks for it.</summary>
	internal virtual SQIsignEngine GetEngine() {
		switch (level) {
		case 1:
			return SQIsignEngine.DoP324();
		case 3:
			return SQIsignEngine.DoP500();
		default:
			return SQIsignEngine.DoP664();
		}
	}
}
