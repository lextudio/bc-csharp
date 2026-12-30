namespace Org.BouncyCastle.Pqc.Crypto.Utilities;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using AsymmetricCipherKeyPair = Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using DerOtherInfo = Org.BouncyCastle.Crypto.Utilities.DerOtherInfo;
using IEncapsulatedSecretExtractor = Org.BouncyCastle.Crypto.IEncapsulatedSecretExtractor;
using IEncapsulatedSecretGenerator = Org.BouncyCastle.Crypto.IEncapsulatedSecretGenerator;
using IKemParameters = Org.BouncyCastle.Pqc.Crypto.IKemParameters;
using ISecretWithEncapsulation = Org.BouncyCastle.Crypto.ISecretWithEncapsulation;
using NtruKemExtractor = Org.BouncyCastle.Pqc.Crypto.Ntru.NtruKemExtractor;
using NtruKemGenerator = Org.BouncyCastle.Pqc.Crypto.Ntru.NtruKemGenerator;
using NtruKeyGenerationParameters = Org.BouncyCastle.Pqc.Crypto.Ntru.NtruKeyGenerationParameters;
using NtruKeyPairGenerator = Org.BouncyCastle.Pqc.Crypto.Ntru.NtruKeyPairGenerator;
using NtruParameters = Org.BouncyCastle.Pqc.Crypto.Ntru.NtruParameters;
using NtruPrivateKeyParameters = Org.BouncyCastle.Pqc.Crypto.Ntru.NtruPrivateKeyParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/*
 * OtherInfo Generator for which can be used for populating the SuppPrivInfo field used to provide shared
 * secret data used with NIST SP 800-56A agreement algorithms.
 */
public partial class PqcOtherInfoGenerator {
	protected readonly DerOtherInfo.Builder m_otherInfoBuilder;

	protected readonly SecureRandom m_random;

	protected bool m_used = false;

	/*
	 * Create a basic builder with just the compulsory fields.
	 *
	 * @param algorithmID the algorithm associated with this invocation of the KDF.
	 * @param partyUInfo  sender party info.
	 * @param partyVInfo  receiver party info.
	 * @param random a source of randomness.
	 */
	public PqcOtherInfoGenerator(AlgorithmIdentifier algorithmID, byte[] partyUInfo, byte[] partyVInfo, SecureRandom random) {
		this.m_otherInfoBuilder = new DerOtherInfo.Builder(algorithmID, partyUInfo, partyVInfo);
		this.m_random = random;
	}

	/*
	 * Party U (initiator) generation.
	 */
	public partial class PartyU : PqcOtherInfoGenerator {
		internal AsymmetricCipherKeyPair aKp;

		internal IEncapsulatedSecretExtractor encSE;

		/*
		 * Create a basic builder with just the compulsory fields for the initiator.
		 *
		 * @param kemParams the key type parameters for populating the private info field.
		 * @param algorithmID the algorithm associated with this invocation of the KDF.
		 * @param partyUInfo  sender party info.
		 * @param partyVInfo  receiver party info.
		 * @param random a source of randomness.
		 */
		public PartyU(IKemParameters kemParams, AlgorithmIdentifier algorithmID, byte[] partyUInfo, byte[] partyVInfo, SecureRandom random) : base(algorithmID, partyUInfo, partyVInfo, random) {
			if (kemParams is NtruParameters) {
				NtruKeyPairGenerator kPg = new NtruKeyPairGenerator();
				kPg.Init(new NtruKeyGenerationParameters(random, (NtruParameters)kemParams));
				aKp = kPg.GenerateKeyPair();
				encSE = new NtruKemExtractor((NtruPrivateKeyParameters)aKp.Private);
			}
			else {
				throw new System.ArgumentException("unknown KEMParameters");
			}
		}

		/*
		 * Add optional supplementary public info (DER tagged, implicit, 0).
		 *
		 * @param suppPubInfo supplementary public info.
		 * @return the current builder instance.
		 */
		public virtual PqcOtherInfoGenerator WithSuppPubInfo(byte[] suppPubInfo) {
			this.m_otherInfoBuilder.WithSuppPubInfo(suppPubInfo);
			return this;
		}

		public virtual byte[] GetSuppPrivInfoPartA() {
			return PqcOtherInfoGenerator.GetEncoded(aKp.Public);
		}

		public virtual DerOtherInfo Generate(byte[] suppPrivInfoPartB) {
			this.m_otherInfoBuilder.WithSuppPrivInfo(encSE.ExtractSecret(suppPrivInfoPartB));
			return m_otherInfoBuilder.Build();
		}
	}

	/*
	 * Party V (responder) generation.
	 */
	public partial class PartyV : PqcOtherInfoGenerator {
		internal IEncapsulatedSecretGenerator encSG;

		/*
		 * Create a basic builder with just the compulsory fields for the responder.
		 *
		 * @param kemParams the key type parameters for populating the private info field.
		 * @param algorithmID the algorithm associated with this invocation of the KDF.
		 * @param partyUInfo  sender party info.
		 * @param partyVInfo  receiver party info.
		 * @param random a source of randomness.
		 */
		public PartyV(IKemParameters kemParams, AlgorithmIdentifier algorithmID, byte[] partyUInfo, byte[] partyVInfo, SecureRandom random) : base(algorithmID, partyUInfo, partyVInfo, random) {
			if (kemParams is NtruParameters) {
				encSG = new NtruKemGenerator(random);
			}
			else {
				throw new System.ArgumentException("unknown KEMParameters");
			}
		}

		/*
		 * Add optional supplementary public info (DER tagged, implicit, 0).
		 *
		 * @param suppPubInfo supplementary public info.
		 * @return the current builder instance.
		 */
		public virtual PqcOtherInfoGenerator WithSuppPubInfo(byte[] suppPubInfo) {
			this.m_otherInfoBuilder.WithSuppPubInfo(suppPubInfo);
			return this;
		}

		public virtual byte[] GetSuppPrivInfoPartB(byte[] suppPrivInfoPartA) {
			m_used = false;
			try {
				ISecretWithEncapsulation bEp = encSG.GenerateEncapsulated(PqcOtherInfoGenerator.GetPublicKey(suppPrivInfoPartA));
				this.m_otherInfoBuilder.WithSuppPrivInfo(bEp.GetSecret());
				return bEp.GetEncapsulation();
			}
			catch (System.IO.IOException e) {
				throw new System.ArgumentException("cannot decode public key");
			}
		}

		public virtual DerOtherInfo Generate() {
			if (m_used) {
				throw new System.InvalidOperationException("builder already used");
			}
			m_used = true;
			return m_otherInfoBuilder.Build();
		}
	}

	private static byte[] GetEncoded(AsymmetricKeyParameter pubKey) {
		try {
			return SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(pubKey).GetEncoded();
		}
		catch (System.IO.IOException e) {
			return null;
		}
	}

	private static AsymmetricKeyParameter GetPublicKey(byte[] enc) {
		return PublicKeyFactory.CreateKey(enc);
	}
}
