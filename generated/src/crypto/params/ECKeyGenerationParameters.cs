namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using ECNamedCurveTable = Org.BouncyCastle.Asn1.X9.ECNamedCurveTable;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class ECKeyGenerationParameters : KeyGenerationParameters {
	private ECDomainParameters domainParams;

	public ECKeyGenerationParameters(ECDomainParameters domainParams, SecureRandom random) : base(random, domainParams.N.BitLength()) {
		this.domainParams = domainParams;
	}

	public virtual ECDomainParameters DomainParameters {
		get {
			return domainParams;
		}
	}

	/// <summary>The parameters themselves, or for a strength only: the named curve that goes with it.</summary>
	public static ECKeyGenerationParameters Of(KeyGenerationParameters param) {
		if (param is ECKeyGenerationParameters) {
			return (ECKeyGenerationParameters)param;
		}
		string name;
		switch (param.Strength) {
		case 192:
			name = "prime192v1";
			break;
		case 224:
			name = "secp224r1";
			break;
		case 239:
			name = "prime239v1";
			break;
		case 256:
			name = "prime256v1";
			break;
		case 384:
			name = "secp384r1";
			break;
		case 521:
			name = "secp521r1";
			break;
		default:
			throw new System.ArgumentException("unknown key size.");
		}
		return new ECKeyGenerationParameters(new ECNamedDomainParameters(ECNamedCurveTable.GetOid(name), ECNamedCurveTable.GetByName(name)), param.Random);
	}
}
