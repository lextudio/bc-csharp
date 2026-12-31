namespace Org.BouncyCastle.Crypto.Constraints;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using CramerShoupKeyParameters = Org.BouncyCastle.Crypto.Parameters.CramerShoupKeyParameters;
using CramerShoupParameters = Org.BouncyCastle.Crypto.Parameters.CramerShoupParameters;
using DHKeyParameters = Org.BouncyCastle.Crypto.Parameters.DHKeyParameters;
using DHParameters = Org.BouncyCastle.Crypto.Parameters.DHParameters;
using DsaKeyParameters = Org.BouncyCastle.Crypto.Parameters.DsaKeyParameters;
using DsaParameters = Org.BouncyCastle.Crypto.Parameters.DsaParameters;
using ECCurve = Org.BouncyCastle.Math.EC.ECCurve;
using ECDomainParameters = Org.BouncyCastle.Crypto.Parameters.ECDomainParameters;
using ECKeyParameters = Org.BouncyCastle.Crypto.Parameters.ECKeyParameters;
using Ed25519PrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.Ed25519PrivateKeyParameters;
using Ed25519PublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.Ed25519PublicKeyParameters;
using Ed448PrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.Ed448PrivateKeyParameters;
using Ed448PublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.Ed448PublicKeyParameters;
using ElGamalKeyParameters = Org.BouncyCastle.Crypto.Parameters.ElGamalKeyParameters;
using ElGamalParameters = Org.BouncyCastle.Crypto.Parameters.ElGamalParameters;
using Gost3410KeyParameters = Org.BouncyCastle.Crypto.Parameters.Gost3410KeyParameters;
using Gost3410Parameters = Org.BouncyCastle.Crypto.Parameters.Gost3410Parameters;
using ICryptoServiceProperties = Org.BouncyCastle.Crypto.ICryptoServiceProperties;
using NaccacheSternKeyParameters = Org.BouncyCastle.Crypto.Parameters.NaccacheSternKeyParameters;
using RsaKeyParameters = Org.BouncyCastle.Crypto.Parameters.RsaKeyParameters;
using Strings = Org.BouncyCastle.Utilities.Strings;
using X25519PrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.X25519PrivateKeyParameters;
using X25519PublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.X25519PublicKeyParameters;
using X448PrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.X448PrivateKeyParameters;
using X448PublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.X448PublicKeyParameters;

public partial class ConstraintUtils {
	/// <summary>
	/// The service names under which the quantum-vulnerable public-key algorithms report to the
	/// constraints framework (upper-cased).
	/// </summary>
	private static readonly Set<string> QUANTUM_VULNERABLE_SERVICES;

	/// <summary>
	/// Return true if the service is one of the quantum-vulnerable public-key algorithms: the
	/// integer factorisation and discrete logarithm schemes NIST IR 8547 deprecates after 2030 and
	/// disallows after 2035 (RSA, DSA, DH/MQV, ECDSA/ECDH and their variants, EdDSA, X25519/X448,
	/// ElGamal, Cramer-Shoup, Naccache-Stern and the KEMs and key agreements built on them). The decision is made on the key or
	/// domain parameters the service reports where it reports any, and otherwise on its name. The
	/// post-quantum algorithms and symmetric services are never quantum-vulnerable.
	/// </summary>
	/// <param name="service">the service properties passed to the constraint.</param>
	/// <returns>true if the service relies on a quantum-vulnerable public-key algorithm, false otherwise.</returns>
	public static bool IsQuantumVulnerable(ICryptoServiceProperties service) {
		object @params = service.Params;
		if (@params is RsaKeyParameters || @params is DsaKeyParameters || @params is DsaParameters || @params is DHKeyParameters || @params is DHParameters || @params is ECKeyParameters || @params is ECDomainParameters || @params is ElGamalKeyParameters || @params is ElGamalParameters || @params is Gost3410KeyParameters || @params is Gost3410Parameters || @params is CramerShoupKeyParameters || @params is CramerShoupParameters || @params is NaccacheSternKeyParameters || @params is X25519PrivateKeyParameters || @params is X25519PublicKeyParameters || @params is X448PrivateKeyParameters || @params is X448PublicKeyParameters || @params is Ed25519PrivateKeyParameters || @params is Ed25519PublicKeyParameters || @params is Ed448PrivateKeyParameters || @params is Ed448PublicKeyParameters) {
			return true;
		}
		string name = service.ServiceName;
		return name != null && QUANTUM_VULNERABLE_SERVICES.Contains(Strings.ToUpperCase(name));
	}

	/// <summary>Return the bits of security for the passed in RSA modulus or DH/DSA group value.</summary>
	/// <param name="p">a modulus or group value</param>
	/// <returns>the security strength in bits.</returns>
	public static int BitsOfSecurityFor(BigInteger p) {
		return BitsOfSecurityForFF(p.BitLength());
	}

	/// <summary>Return the bits of security for the passed in Elliptic Curve.</summary>
	/// <param name="curve">the ECCurve of interest.</param>
	/// <returns>the security strength in bits.</returns>
	public static int BitsOfSecurityFor(ECCurve curve) {
		int sBits = (curve.FieldSize + 1) / 2;
		return (sBits > 256) ? 256 : sBits;
	}

	public static int BitsOfSecurityForFF(int strength) {
		if (strength >= 2048) {
			return (strength >= 3072) ? ((strength >= 7680) ? ((strength >= 15360) ? 256 : 192) : 128) : 112;
		}
		return (strength >= 1024) ? 80 : 20;
		// TODO: possibly a bit harsh...
	}

	static ConstraintUtils() {
		QUANTUM_VULNERABLE_SERVICES = new HashSet<string>();
		{
			string[] names = new string[] { "RSA", "RSAKem", "RSAKeyGen", "DSA", "DSAKeyGen", "DH", "DHU", "DHB", "DHKeyGen", "DHBasicKeyGen", "MQV", "ECDH", "ECCDH", "ECCDHU", "ECMQV", "ECDSA", "ECNR", "ECGOST3410", "ECIESKem", "ECVKO", "ECCSI", "ECKeyGen", "GOST3410", "GOST3410KeyGen", "SM2", "SM2KE", "SM2KeyGen", "X25519", "X25519KeyGen", "X448", "X448KeyGen", "Ed25519", "Ed25519KeyGen", "Ed448", "Ed448KeyGen", "ElGamalKeyGen", "CramerShoup", "CramerShoupKeyGen", "NaccacheStern", "NaccacheStern KeyGen", "DSTU4145", "BIP340" };
			for (int i = 0; i != names.Length; i++) {
				QUANTUM_VULNERABLE_SERVICES.Add(Strings.ToUpperCase(names[i]));
			}
		}
	}
}
