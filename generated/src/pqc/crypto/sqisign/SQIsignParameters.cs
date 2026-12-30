namespace Org.BouncyCastle.Pqc.Crypto.Sqisign;

using Org.BouncyCastle.Sharpen;

/*
 * Parameter sets for SQIsign (Short Quaternion and Isogeny Signature) version 3.0, the NIST PQC
 * additional-signatures candidate based on isogenies of supersingular elliptic curves. The three parameter sets
 * are those of the reference implementation for NIST security categories I, III and V, named here by level; the
 * reference implementation names them by their prime:
 * <ul>
 * <li>{@code sqisign_lvl1}: p324_3, p = 3 * 2^324 - 1;</li>
 * <li>{@code sqisign_lvl3}: p500_27, p = 27 * 2^500 - 1;</li>
 * <li>{@code sqisign_lvl5}: p664_17, p = 17 * 2^664 - 1.</li>
 * </ul>
 * <p>
 * Byte sizes are taken from {@code src/nistapi/<prime>/api.h} of the reference C implementation.
 * </p>
 */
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

	public virtual string GetName() {
		return name;
	}

	public virtual int GetPublicKeyLength() {
		return publicKeyBytes;
	}

	public virtual int GetPrivateKeyLength() {
		return secretKeyBytes;
	}

	public virtual int GetSignatureLength() {
		return signatureBytes;
	}

	/* The engine of this parameter set, built the first time any caller asks for it. */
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
