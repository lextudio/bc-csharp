namespace Org.BouncyCastle.Crypto.Agreement;

using Org.BouncyCastle.Sharpen;
using ConstraintUtils = Org.BouncyCastle.Crypto.Constraints.ConstraintUtils;
using CryptoServicePurpose = Org.BouncyCastle.Crypto.CryptoServicePurpose;
using DHKeyParameters = Org.BouncyCastle.Crypto.Parameters.DHKeyParameters;
using DefaultServiceProperties = Org.BouncyCastle.Crypto.Constraints.DefaultServiceProperties;
using ECKeyParameters = Org.BouncyCastle.Crypto.Parameters.ECKeyParameters;
using ICryptoServiceProperties = Org.BouncyCastle.Crypto.ICryptoServiceProperties;
using X25519PrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.X25519PrivateKeyParameters;
using X448PrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.X448PrivateKeyParameters;

internal partial class Utils {
	internal static ICryptoServiceProperties GetDefaultProperties(string algorithm, ECKeyParameters k) {
		return new DefaultServiceProperties(algorithm, ConstraintUtils.BitsOfSecurityFor(k.Parameters.Curve), k, CryptoServicePurpose.AGREEMENT);
	}

	internal static ICryptoServiceProperties GetDefaultProperties(string algorithm, DHKeyParameters k) {
		return new DefaultServiceProperties(algorithm, ConstraintUtils.BitsOfSecurityFor(k.Parameters.P), k, CryptoServicePurpose.AGREEMENT);
	}

	internal static ICryptoServiceProperties GetDefaultProperties(string algorithm, X448PrivateKeyParameters k) {
		return new DefaultServiceProperties(algorithm, 224, k, CryptoServicePurpose.AGREEMENT);
	}

	internal static ICryptoServiceProperties GetDefaultProperties(string algorithm, X25519PrivateKeyParameters k) {
		return new DefaultServiceProperties(algorithm, 128, k, CryptoServicePurpose.AGREEMENT);
	}
}
