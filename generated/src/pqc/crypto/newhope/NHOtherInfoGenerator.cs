namespace Org.BouncyCastle.Pqc.Crypto.Newhope;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using AsymmetricCipherKeyPair = Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair;
using DerOtherInfo = Org.BouncyCastle.Crypto.Utilities.DerOtherInfo;
using ExchangePair = Org.BouncyCastle.Pqc.Crypto.ExchangePair;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using IPqcObjectIdentifiers = Org.BouncyCastle.Pqc.Asn1.IPqcObjectIdentifiers;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;
using SubjectPublicKeyInfo = Org.BouncyCastle.Asn1.X509.SubjectPublicKeyInfo;

/// <summary>
/// OtherInfo Generator for which can be used for populating the SuppPrivInfo field used to provide shared
/// secret data used with NIST SP 800-56A agreement algorithms.
/// </summary>
public partial class NHOtherInfoGenerator {
	protected readonly DerOtherInfo.Builder otherInfoBuilder;

	protected readonly SecureRandom random;

	protected bool used = false;

	/// <summary>Create a basic builder with just the compulsory fields.</summary>
	/// <param name="algorithmID">the algorithm associated with this invocation of the KDF.</param>
	/// <param name="partyUInfo">sender party info.</param>
	/// <param name="partyVInfo">receiver party info.</param>
	/// <param name="random">a source of randomness.</param>
	public NHOtherInfoGenerator(AlgorithmIdentifier algorithmID, byte[] partyUInfo, byte[] partyVInfo, SecureRandom random) {
		this.otherInfoBuilder = new DerOtherInfo.Builder(algorithmID, partyUInfo, partyVInfo);
		this.random = random;
	}

	/// <summary>Party U (initiator) generation.</summary>
	public partial class PartyU : NHOtherInfoGenerator {
		internal AsymmetricCipherKeyPair aKp;

		internal NHAgreement agreement = new NHAgreement();

		public PartyU(AlgorithmIdentifier algorithmID, byte[] partyUInfo, byte[] partyVInfo, SecureRandom random) : base(algorithmID, partyUInfo, partyVInfo, random) {
			NHKeyPairGenerator kpGen = new NHKeyPairGenerator();
			kpGen.Init(new KeyGenerationParameters(random, 2048));
			aKp = kpGen.GenerateKeyPair();
			agreement.Init(aKp.Private);
		}

		/// <summary>Add optional supplementary public info (DER tagged, implicit, 0).</summary>
		/// <param name="suppPubInfo">supplementary public info.</param>
		/// <returns>the current builder instance.</returns>
		public virtual NHOtherInfoGenerator WithSuppPubInfo(byte[] suppPubInfo) {
			this.otherInfoBuilder.WithSuppPubInfo(suppPubInfo);
			return this;
		}

		public virtual byte[] SuppPrivInfoPartA {
			get {
				return NHOtherInfoGenerator.GetEncoded((NHPublicKeyParameters)aKp.Public);
			}
		}

		public virtual DerOtherInfo Generate(byte[] suppPrivInfoPartB) {
			if (used) {
				throw new System.InvalidOperationException("builder already used");
			}
			used = true;
			this.otherInfoBuilder.WithSuppPrivInfo(agreement.CalculateAgreement(NHOtherInfoGenerator.GetPublicKey(suppPrivInfoPartB)));
			return otherInfoBuilder.Build();
		}
	}

	/// <summary>Party V (responder) generation.</summary>
	public partial class PartyV : NHOtherInfoGenerator {
		public PartyV(AlgorithmIdentifier algorithmID, byte[] partyUInfo, byte[] partyVInfo, SecureRandom random) : base(algorithmID, partyUInfo, partyVInfo, random) {
		}

		/// <summary>Add optional supplementary public info (DER tagged, implicit, 0).</summary>
		/// <param name="suppPubInfo">supplementary public info.</param>
		/// <returns>the current builder instance.</returns>
		public virtual NHOtherInfoGenerator WithSuppPubInfo(byte[] suppPubInfo) {
			this.otherInfoBuilder.WithSuppPubInfo(suppPubInfo);
			return this;
		}

		public virtual byte[] GetSuppPrivInfoPartB(byte[] suppPrivInfoPartA) {
			NHExchangePairGenerator exchGen = new NHExchangePairGenerator(random);
			ExchangePair bEp = exchGen.GenerateExchange(NHOtherInfoGenerator.GetPublicKey(suppPrivInfoPartA));
			this.otherInfoBuilder.WithSuppPrivInfo(bEp.SharedValue);
			return NHOtherInfoGenerator.GetEncoded((NHPublicKeyParameters)bEp.PublicKey);
		}

		public virtual DerOtherInfo Generate() {
			if (used) {
				throw new System.InvalidOperationException("builder already used");
			}
			used = true;
			return otherInfoBuilder.Build();
		}
	}

	private static byte[] GetEncoded(NHPublicKeyParameters pubKey) {
		SubjectPublicKeyInfo pki;
		try {
			AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(IPqcObjectIdentifiers.newHope);
			pki = new SubjectPublicKeyInfo(algorithmIdentifier, pubKey.PubData);
			return pki.GetEncoded();
		}
		catch (System.IO.IOException e) {
			return null;
		}
	}

	private static NHPublicKeyParameters GetPublicKey(byte[] enc) {
		SubjectPublicKeyInfo pki = SubjectPublicKeyInfo.GetInstance(enc);
		return new NHPublicKeyParameters(pki.PublicKey.Octets);
	}
}
