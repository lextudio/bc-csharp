namespace Org.BouncyCastle.Crypto.Generators;

using Org.BouncyCastle.Sharpen;
using AsymmetricCipherKeyPair = Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using ConstraintUtils = Org.BouncyCastle.Crypto.Constraints.ConstraintUtils;
using CryptoServicePurpose = Org.BouncyCastle.Crypto.CryptoServicePurpose;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using DefaultServiceProperties = Org.BouncyCastle.Crypto.Constraints.DefaultServiceProperties;
using ECDomainParameters = Org.BouncyCastle.Crypto.Parameters.ECDomainParameters;
using ECKeyGenerationParameters = Org.BouncyCastle.Crypto.Parameters.ECKeyGenerationParameters;
using IECMultiplier = Org.BouncyCastle.Math.EC.Multiplier.IECMultiplier;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using ECPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.ECPrivateKeyParameters;
using ECPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.ECPublicKeyParameters;
using FixedPointCombMultiplier = Org.BouncyCastle.Math.EC.Multiplier.FixedPointCombMultiplier;
using IAsymmetricCipherKeyPairGenerator = Org.BouncyCastle.Crypto.IAsymmetricCipherKeyPairGenerator;
using IECConstants = Org.BouncyCastle.Math.EC.IECConstants;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;
using WNafUtilities = Org.BouncyCastle.Math.EC.Multiplier.WNafUtilities;

public partial class ECKeyPairGenerator : IAsymmetricCipherKeyPairGenerator, IECConstants {
	private readonly string name;

	internal ECDomainParameters @params;

	internal SecureRandom random;

	public ECKeyPairGenerator() : this("ECKeyGen") {
	}

	public ECKeyPairGenerator(string name) {
		this.name = name;
	}

	public virtual void Init(KeyGenerationParameters param) {
		CheckGost(param);
		ECKeyGenerationParameters ecP = ECKeyGenerationParameters.Of(param);
		this.random = ecP.Random;
		this.@params = WithGost(ecP.DomainParameters);
		CryptoServicesRegistrar.CheckConstraints(new DefaultServiceProperties(name, ConstraintUtils.BitsOfSecurityFor(this.@params.Curve), ecP.DomainParameters, CryptoServicePurpose.Keygen));
	}

	/// <summary>
	/// Given the domain parameters this routine generates an EC key
	/// pair in accordance with X9.62 section 5.2.1 pages 26, 27.
	/// </summary>
	public virtual AsymmetricCipherKeyPair GenerateKeyPair() {
		BigInteger n = @params.N;
		int nBitLength = n.BitLength();
		int minWeight = nBitLength >>> 2;
		BigInteger d;
		for (; ; ) {
			d = BigIntegers.CreateRandomBigInteger(nBitLength, random);
			if (IsOutOfRangeD(d, n)) {
				continue;
			}
			if (WNafUtilities.GetNafWeight(d) < minWeight) {
				continue;
			}
			break;
		}
		ECPoint Q = CreateBasePointMultiplier().Multiply(@params.G, d);
		return new AsymmetricCipherKeyPair(new ECPublicKeyParameters(Algorithm, Q, @params), new ECPrivateKeyParameters(Algorithm, d, @params));
	}

	protected virtual bool IsOutOfRangeD(BigInteger d, BigInteger n) {
		return d.CompareTo(IECConstants.One) < 0 || (d.CompareTo(n) >= 0);
	}

	protected virtual IECMultiplier CreateBasePointMultiplier() {
		return new FixedPointCombMultiplier();
	}
}
