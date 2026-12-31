namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

/// <summary>
/// Public key of the ML-KEM + ECDH composite encryption algorithms <see cref="IPublicKeyAlgorithmTags.Mlkem768X25519"/>
/// and <see cref="IPublicKeyAlgorithmTags.Mlkem1024X448"/> (RFC 9980 sec. 4.3.2.1): the fixed-length ECDH public key
/// in the RFC 7748 encoding of its curve, followed by the fixed-length ML-KEM encapsulation key in the FIPS 203
/// encoding.
/// </summary>
/// <seealso href="https://www.rfc-editor.org/rfc/rfc9980.html#section-4.3.2.1"/>
/// <remarks>
/// The component lengths are fixed by the algorithm ID (RFC 9980 Tables 3 and 4), so the key knows which
/// algorithm it belongs to and the two components can be read back with <see cref="MLKemCompositePublicBcpgKey.ECDHPublicKey"/> and
/// <see cref="MLKemCompositePublicBcpgKey.MLKEMPublicKey"/>.
/// </remarks>
public partial class MLKemCompositePublicBcpgKey : OctetArrayBcpgKey {
	private readonly int algorithm;

	/// <summary>Parse the public key of the given composite algorithm from the packet stream.</summary>
	/// <param name="algorithm">
	/// public key algorithm ID, <see cref="IPublicKeyAlgorithmTags.Mlkem768X25519"/> or
	///                  <see cref="IPublicKeyAlgorithmTags.Mlkem1024X448"/>
	/// </param>
	/// <param name="in">packet input stream positioned at the algorithm-specific key material</param>
	/// <remarks>Throws <c>IOException</c> if the key cannot be read</remarks>
	public MLKemCompositePublicBcpgKey(int algorithm, BcpgInputStream @in) : base(GetLength(algorithm), @in) {
		this.algorithm = algorithm;
	}

	/// <summary>Construct the public key of the given composite algorithm from its two components.</summary>
	/// <param name="algorithm">
	/// public key algorithm ID, <see cref="IPublicKeyAlgorithmTags.Mlkem768X25519"/> or
	///                  <see cref="IPublicKeyAlgorithmTags.Mlkem1024X448"/>
	/// </param>
	/// <param name="ecdhPublicKey">the X25519 (32 octets) or X448 (56 octets) public key</param>
	/// <param name="mlkemPublicKey">the ML-KEM-768 (1184 octets) or ML-KEM-1024 (1568 octets) encapsulation key</param>
	public MLKemCompositePublicBcpgKey(int algorithm, byte[] ecdhPublicKey, byte[] mlkemPublicKey) : base(GetLength(algorithm), Concatenate(algorithm, ecdhPublicKey, mlkemPublicKey)) {
		this.algorithm = algorithm;
	}

	private static byte[] Concatenate(int algorithm, byte[] ecdhPublicKey, byte[] mlkemPublicKey) {
		CheckLength("ECDH public key", GetECDHPublicKeyLength(algorithm), ecdhPublicKey);
		CheckLength("ML-KEM public key", GetMLKEMPublicKeyLength(algorithm), mlkemPublicKey);
		return Arrays.Concatenate(ecdhPublicKey, mlkemPublicKey);
	}

	internal static void CheckLength(string name, int expected, byte[] value) {
		if (value == null || value.Length != expected) {
			throw new System.ArgumentException("unexpected " + name + " length: expected " + expected + " bytes, got " + (value == null ? "null" : Strings.ValueOf(value.Length)));
		}
	}

	/// <summary>Return the public key algorithm ID this key belongs to.</summary>
	/// <value>
	/// <see cref="IPublicKeyAlgorithmTags.Mlkem768X25519"/> or <see cref="IPublicKeyAlgorithmTags.Mlkem1024X448"/>
	/// </value>
	public virtual int Algorithm {
		get {
			return algorithm;
		}
	}

	/// <summary>Return the ECDH (X25519 or X448) public key component.</summary>
	/// <value>ECDH public key in RFC 7748 encoding</value>
	public virtual byte[] ECDHPublicKey {
		get {
			byte[] key = GetKey();
			return Arrays.CopyOf(key, GetECDHPublicKeyLength(algorithm));
		}
	}

	/// <summary>Return the ML-KEM encapsulation key component.</summary>
	/// <value>ML-KEM public key in FIPS 203 encoding</value>
	public virtual byte[] MLKEMPublicKey {
		get {
			byte[] key = GetKey();
			return Arrays.CopyOfRange(key, GetECDHPublicKeyLength(algorithm), key.Length);
		}
	}

	/// <summary>
	/// Return the length of the algorithm-specific public key material for the given composite algorithm.
	/// </summary>
	/// <param name="algorithm">public key algorithm ID</param>
	/// <returns>total octet length of the ECDH and ML-KEM public keys</returns>
	public static int GetLength(int algorithm) {
		return GetECDHPublicKeyLength(algorithm) + GetMLKEMPublicKeyLength(algorithm);
	}

	/// <summary>Return the length of the ECDH public key component (RFC 9980 Table 3).</summary>
	/// <param name="algorithm">public key algorithm ID</param>
	/// <returns>32 for X25519, 56 for X448</returns>
	public static int GetECDHPublicKeyLength(int algorithm) {
		switch (algorithm) {
		case IPublicKeyAlgorithmTags.Mlkem768X25519:
			return X25519PublicBcpgKey.Length;
		case IPublicKeyAlgorithmTags.Mlkem1024X448:
			return X448PublicBcpgKey.Length;
		default:
			throw new System.ArgumentException("not an ML-KEM composite algorithm: " + algorithm);
		}
	}

	/// <summary>Return the length of the ML-KEM encapsulation key component (RFC 9980 Table 4).</summary>
	/// <param name="algorithm">public key algorithm ID</param>
	/// <returns>1184 for ML-KEM-768, 1568 for ML-KEM-1024</returns>
	public static int GetMLKEMPublicKeyLength(int algorithm) {
		switch (algorithm) {
		case IPublicKeyAlgorithmTags.Mlkem768X25519:
			return 1184;
		case IPublicKeyAlgorithmTags.Mlkem1024X448:
			return 1568;
		default:
			throw new System.ArgumentException("not an ML-KEM composite algorithm: " + algorithm);
		}
	}

	/// <summary>Return the length of the ML-KEM ciphertext carried in a PKESK packet (RFC 9980 Table 4).</summary>
	/// <param name="algorithm">public key algorithm ID</param>
	/// <returns>1088 for ML-KEM-768, 1568 for ML-KEM-1024</returns>
	public static int GetMLKEMCiphertextLength(int algorithm) {
		switch (algorithm) {
		case IPublicKeyAlgorithmTags.Mlkem768X25519:
			return 1088;
		case IPublicKeyAlgorithmTags.Mlkem1024X448:
			return 1568;
		default:
			throw new System.ArgumentException("not an ML-KEM composite algorithm: " + algorithm);
		}
	}
}
