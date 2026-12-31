namespace Org.BouncyCastle.Crypto;

using Org.BouncyCastle.Sharpen;

public partial class CryptoServicePurpose : Org.BouncyCastle.Sharpen.Enum {
	public static readonly CryptoServicePurpose Agreement = (CryptoServicePurpose)new CryptoServicePurpose(0).Init("AGREEMENT", 0);

	public static readonly CryptoServicePurpose Encryption = (CryptoServicePurpose)new CryptoServicePurpose(1).Init("ENCRYPTION", 1);

	public static readonly CryptoServicePurpose Decryption = (CryptoServicePurpose)new CryptoServicePurpose(2).Init("DECRYPTION", 2);

	public static readonly CryptoServicePurpose Keygen = (CryptoServicePurpose)new CryptoServicePurpose(3).Init("KEYGEN", 3);

	public static readonly CryptoServicePurpose Signing = (CryptoServicePurpose)new CryptoServicePurpose(4).Init("SIGNING", 4);

	// for signatures (and digests)
	public static readonly CryptoServicePurpose Verifying = (CryptoServicePurpose)new CryptoServicePurpose(5).Init("VERIFYING", 5);

	public static readonly CryptoServicePurpose Authentication = (CryptoServicePurpose)new CryptoServicePurpose(6).Init("AUTHENTICATION", 6);

	// for MACs (and digests)
	public static readonly CryptoServicePurpose Verification = (CryptoServicePurpose)new CryptoServicePurpose(7).Init("VERIFICATION", 7);

	public static readonly CryptoServicePurpose Prf = (CryptoServicePurpose)new CryptoServicePurpose(8).Init("PRF", 8);

	public static readonly CryptoServicePurpose Any = (CryptoServicePurpose)new CryptoServicePurpose(9).Init("ANY", 9);

	/// <summary>
	/// A primitive built inside another algorithm's engine as a fixed part of that algorithm - the
	/// SHAKE an ML-DSA or ML-KEM engine expands its matrix with, the tree hash of a stateful
	/// hash-based signature. It is not a service in its own right and is not checked against the
	/// constraints: the enclosing algorithm reports for it, with the strength of its parameter set.
	/// </summary>
	public static readonly CryptoServicePurpose Internal = (CryptoServicePurpose)new CryptoServicePurpose(10).Init("INTERNAL", 10);

	private static readonly CryptoServicePurpose[] values_ = { CryptoServicePurpose.Agreement, Encryption, Decryption, Keygen, Signing, Verifying, Authentication, Verification, Prf, Any, CryptoServicePurpose.Internal };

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

	/// <summary>
	/// The stable numeric code for this purpose. It is written as the trailing byte of a digest's
	/// encoded state, so - unlike <c>ordinal()</c> - it must not shift if the constants are ever
	/// reordered; each constant carries its own code for that reason.
	/// </summary>
	public virtual int Code {
		get {
			return code;
		}
	}

	/// <summary>Return the purpose with the given <see cref="CryptoServicePurpose.Code">code</see>.</summary>
	/// <remarks>Throws <c>IllegalArgumentException</c> if no purpose has that code.</remarks>
	public static CryptoServicePurpose ForCode(int code) {
		foreach (CryptoServicePurpose purpose in Values()) {
			if (purpose.code == code) {
				return purpose;
			}
		}
		throw new System.ArgumentException("unknown CryptoServicePurpose code: " + code);
	}
}
