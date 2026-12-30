namespace Org.BouncyCastle.Pqc.Crypto.Newhope;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using AsymmetricCipherKeyPair = Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair;
using DerOtherInfo = Org.BouncyCastle.Crypto.Utilities.DerOtherInfo;
using ExchangePair = Org.BouncyCastle.Pqc.Crypto.ExchangePair;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using PqcObjectIdentifiers = Org.BouncyCastle.Pqc.Asn1.PqcObjectIdentifiers;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;
using SubjectPublicKeyInfo = Org.BouncyCastle.Asn1.X509.SubjectPublicKeyInfo;

/*
 * OtherInfo Generator for which can be used for populating the SuppPrivInfo field used to provide shared
 * secret data used with NIST SP 800-56A agreement algorithms.
 */
public partial class NHOtherInfoGenerator {
	protected readonly DerOtherInfo.Builder otherInfoBuilder;

	protected readonly SecureRandom random;

	protected bool used = false;

	/*
	 * Create a basic builder with just the compulsory fields.
	 *
	 * @param algorithmID the algorithm associated with this invocation of the KDF.
	 * @param partyUInfo  sender party info.
	 * @param partyVInfo  receiver party info.
	 * @param random a source of randomness.
	 */
	public NHOtherInfoGenerator(AlgorithmIdentifier algorithmID, byte[] partyUInfo, byte[] partyVInfo, SecureRandom random) {
		this.otherInfoBuilder = new DerOtherInfo.Builder(algorithmID, partyUInfo, partyVInfo);
		this.random = random;
	}

	/*
	 * Party U (initiator) generation.
	 */
	public partial class PartyU : NHOtherInfoGenerator {
		internal AsymmetricCipherKeyPair aKp;

		internal NHAgreement agreement = new NHAgreement();

		public PartyU(AlgorithmIdentifier algorithmID, byte[] partyUInfo, byte[] partyVInfo, SecureRandom random) : base(algorithmID, partyUInfo, partyVInfo, random) {
			NHKeyPairGenerator kpGen = new NHKeyPairGenerator();
			kpGen.Init(new KeyGenerationParameters(random, 2048));
			aKp = kpGen.GenerateKeyPair();
			agreement.Init(aKp.Private);
		}

		/*
		 * Add optional supplementary public info (DER tagged, implicit, 0).
		 *
		 * @param suppPubInfo supplementary public info.
		 * @return the current builder instance.
		 */
		public virtual NHOtherInfoGenerator WithSuppPubInfo(byte[] suppPubInfo) {
			this.otherInfoBuilder.WithSuppPubInfo(suppPubInfo);
			return this;
		}

		public virtual byte[] GetSuppPrivInfoPartA() {
			return NHOtherInfoGenerator.GetEncoded((NHPublicKeyParameters)aKp.Public);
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

	/*
	 * Party V (responder) generation.
	 */
	public partial class PartyV : NHOtherInfoGenerator {
		public PartyV(AlgorithmIdentifier algorithmID, byte[] partyUInfo, byte[] partyVInfo, SecureRandom random) : base(algorithmID, partyUInfo, partyVInfo, random) {
		}

		/*
		 * Add optional supplementary public info (DER tagged, implicit, 0).
		 *
		 * @param suppPubInfo supplementary public info.
		 * @return the current builder instance.
		 */
		public virtual NHOtherInfoGenerator WithSuppPubInfo(byte[] suppPubInfo) {
			this.otherInfoBuilder.WithSuppPubInfo(suppPubInfo);
			return this;
		}

		public virtual byte[] GetSuppPrivInfoPartB(byte[] suppPrivInfoPartA) {
			NHExchangePairGenerator exchGen = new NHExchangePairGenerator(random);
			ExchangePair bEp = exchGen.GenerateExchange(NHOtherInfoGenerator.GetPublicKey(suppPrivInfoPartA));
			this.otherInfoBuilder.WithSuppPrivInfo(bEp.GetSharedValue());
			return NHOtherInfoGenerator.GetEncoded((NHPublicKeyParameters)bEp.GetPublicKey());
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
			AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(PqcObjectIdentifiers.newHope);
			pki = new SubjectPublicKeyInfo(algorithmIdentifier, pubKey.GetPubData());
			return pki.GetEncoded();
		}
		catch (System.IO.IOException e) {
			return null;
		}
	}

	private static NHPublicKeyParameters GetPublicKey(byte[] enc) {
		SubjectPublicKeyInfo pki = SubjectPublicKeyInfo.GetInstance(enc);
		return new NHPublicKeyParameters(pki.PublicKey.GetOctets());
	}
}
