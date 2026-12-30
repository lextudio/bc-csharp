namespace Org.BouncyCastle.Crypto;

using Org.BouncyCastle.Sharpen;

public partial class CryptoServicePurpose : Org.BouncyCastle.Sharpen.Enum {
	public static readonly CryptoServicePurpose AGREEMENT = (CryptoServicePurpose)new CryptoServicePurpose(0).Init("AGREEMENT", 0);

	public static readonly CryptoServicePurpose ENCRYPTION = (CryptoServicePurpose)new CryptoServicePurpose(1).Init("ENCRYPTION", 1);

	public static readonly CryptoServicePurpose DECRYPTION = (CryptoServicePurpose)new CryptoServicePurpose(2).Init("DECRYPTION", 2);

	public static readonly CryptoServicePurpose KEYGEN = (CryptoServicePurpose)new CryptoServicePurpose(3).Init("KEYGEN", 3);

	public static readonly CryptoServicePurpose SIGNING = (CryptoServicePurpose)new CryptoServicePurpose(4).Init("SIGNING", 4);

	// for signatures (and digests)
	public static readonly CryptoServicePurpose VERIFYING = (CryptoServicePurpose)new CryptoServicePurpose(5).Init("VERIFYING", 5);

	public static readonly CryptoServicePurpose AUTHENTICATION = (CryptoServicePurpose)new CryptoServicePurpose(6).Init("AUTHENTICATION", 6);

	// for MACs (and digests)
	public static readonly CryptoServicePurpose VERIFICATION = (CryptoServicePurpose)new CryptoServicePurpose(7).Init("VERIFICATION", 7);

	public static readonly CryptoServicePurpose PRF = (CryptoServicePurpose)new CryptoServicePurpose(8).Init("PRF", 8);

	public static readonly CryptoServicePurpose ANY = (CryptoServicePurpose)new CryptoServicePurpose(9).Init("ANY", 9);

	/*
	 * A primitive built inside another algorithm's engine as a fixed part of that algorithm - the
	 * SHAKE an ML-DSA or ML-KEM engine expands its matrix with, the tree hash of a stateful
	 * hash-based signature. It is not a service in its own right and is not checked against the
	 * constraints: the enclosing algorithm reports for it, with the strength of its parameter set.
	 */
	public static readonly CryptoServicePurpose INTERNAL = (CryptoServicePurpose)new CryptoServicePurpose(10).Init("INTERNAL", 10);

	private static readonly CryptoServicePurpose[] values_ = { AGREEMENT, ENCRYPTION, DECRYPTION, KEYGEN, SIGNING, VERIFYING, AUTHENTICATION, VERIFICATION, PRF, ANY, INTERNAL };

	public static CryptoServicePurpose[] Values() {
		return (CryptoServicePurpose[])values_.Clone();
	}

	public static CryptoServicePurpose ValueOf(string name) {
		return (CryptoServicePurpose)Org.BouncyCastle.Sharpen.Enum.ValueOf(typeof(CryptoServicePurpose), name);
	}

	private readonly int code;

	internal CryptoServicePurpose(int code) {
		this.code = code;
	}

	/*
	 * The stable numeric code for this purpose. It is written as the trailing byte of a digest's
	 * encoded state, so - unlike {@link #ordinal()} - it must not shift if the constants are ever
	 * reordered; each constant carries its own code for that reason.
	 */
	public virtual int GetCode() {
		return code;
	}

	/*
	 * Return the purpose with the given {@link #getCode() code}.
	 *
	 * @throws IllegalArgumentException if no purpose has that code.
	 */
	public static CryptoServicePurpose ForCode(int code) {
		foreach (CryptoServicePurpose purpose in Values()) {
			if (purpose.code == code) {
				return purpose;
			}
		}
		throw new System.ArgumentException("unknown CryptoServicePurpose code: " + code);
	}
}
