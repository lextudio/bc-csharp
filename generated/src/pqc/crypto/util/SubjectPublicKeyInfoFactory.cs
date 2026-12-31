namespace Org.BouncyCastle.Pqc.Crypto.Utilities;

using Org.BouncyCastle.Sharpen;
using AIMerPublicKeyParameters = Org.BouncyCastle.Pqc.Crypto.Aimer.AIMerPublicKeyParameters;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using BikePublicKeyParameters = Org.BouncyCastle.Pqc.Crypto.Bike.BikePublicKeyParameters;
using DerOctetString = Org.BouncyCastle.Asn1.DerOctetString;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DilithiumPublicKeyParameters = Org.BouncyCastle.Pqc.Crypto.Crystals.Dilithium.DilithiumPublicKeyParameters;
using FaestPublicKeyParameters = Org.BouncyCastle.Pqc.Crypto.Faest.FaestPublicKeyParameters;
using FalconPublicKeyParameters = Org.BouncyCastle.Pqc.Crypto.Falcon.FalconPublicKeyParameters;
using HaetaePublicKeyParameters = Org.BouncyCastle.Pqc.Crypto.Haetae.HaetaePublicKeyParameters;
using HawkPublicKeyParameters = Org.BouncyCastle.Pqc.Legacy.Hawk.HawkPublicKeyParameters;
using HqcPublicKeyParameters = Org.BouncyCastle.Pqc.Crypto.Hqc.HqcPublicKeyParameters;
using MayoPublicKeyParameters = Org.BouncyCastle.Pqc.Crypto.Mayo.MayoPublicKeyParameters;
using MqomPublicKeyParameters = Org.BouncyCastle.Pqc.Crypto.Mqom.MqomPublicKeyParameters;
using NHPublicKeyParameters = Org.BouncyCastle.Pqc.Crypto.Newhope.NHPublicKeyParameters;
using NtruLPRimePublicKeyParameters = Org.BouncyCastle.Pqc.Crypto.NtruPrime.NtruLPRimePublicKeyParameters;
using NtruPlusPublicKeyParameters = Org.BouncyCastle.Pqc.Crypto.Ntruplus.NtruPlusPublicKeyParameters;
using NtruPublicKeyParameters = Org.BouncyCastle.Pqc.Crypto.Ntru.NtruPublicKeyParameters;
using IPqcObjectIdentifiers = Org.BouncyCastle.Pqc.Asn1.IPqcObjectIdentifiers;
using QruovPublicKeyParameters = Org.BouncyCastle.Pqc.Crypto.Qruov.QruovPublicKeyParameters;
using SDitHPublicKeyParameters = Org.BouncyCastle.Pqc.Crypto.Sdith.SDitHPublicKeyParameters;
using SNtruPrimePublicKeyParameters = Org.BouncyCastle.Pqc.Crypto.NtruPrime.SNtruPrimePublicKeyParameters;
using SQIsignPublicKeyParameters = Org.BouncyCastle.Pqc.Crypto.Sqisign.SQIsignPublicKeyParameters;
using SaberPublicKeyParameters = Org.BouncyCastle.Pqc.Crypto.Saber.SaberPublicKeyParameters;
using SmaugTPublicKeyParameters = Org.BouncyCastle.Pqc.Crypto.Smaugt.SmaugTPublicKeyParameters;
using SnovaPublicKeyParameters = Org.BouncyCastle.Pqc.Crypto.Snova.SnovaPublicKeyParameters;
using Sphincs256KeyParams = Org.BouncyCastle.Pqc.Asn1.Sphincs256KeyParams;
using SphincsPlusPublicKeyParameters = Org.BouncyCastle.Pqc.Crypto.SphincsPlus.SphincsPlusPublicKeyParameters;
using SphincsPublicKeyParameters = Org.BouncyCastle.Pqc.Crypto.Sphincs.SphincsPublicKeyParameters;
using SubjectPublicKeyInfo = Org.BouncyCastle.Asn1.X509.SubjectPublicKeyInfo;
using UovPublicKeyParameters = Org.BouncyCastle.Pqc.Crypto.Uov.UovPublicKeyParameters;

/// <summary>Factory to create ASN.1 subject public key info objects from lightweight public keys.</summary>
public partial class SubjectPublicKeyInfoFactory {
	private SubjectPublicKeyInfoFactory() {
	}

	/// <summary>Create a SubjectPublicKeyInfo public key.</summary>
	/// <param name="publicKey">the key to be encoded into the info object.</param>
	/// <returns>a SubjectPublicKeyInfo representing the key.</returns>
	/// <remarks>Throws <c>java.io.IOException</c> on an error encoding the key</remarks>
	public static SubjectPublicKeyInfo CreateSubjectPublicKeyInfo(AsymmetricKeyParameter publicKey) {
		if (publicKey is SphincsPublicKeyParameters) {
			SphincsPublicKeyParameters @params = (SphincsPublicKeyParameters)publicKey;
			AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(IPqcObjectIdentifiers.sphincs256, new Sphincs256KeyParams(Utils.Sphincs256LookupTreeAlgID(@params.GetTreeDigest())));
			return new SubjectPublicKeyInfo(algorithmIdentifier, @params.GetKeyData());
		}
		else if (publicKey is NHPublicKeyParameters) {
			NHPublicKeyParameters @params = (NHPublicKeyParameters)publicKey;
			AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(IPqcObjectIdentifiers.newHope);
			return new SubjectPublicKeyInfo(algorithmIdentifier, @params.PubData);
		}
		else if (publicKey is SphincsPlusPublicKeyParameters) {
			SphincsPlusPublicKeyParameters @params = (SphincsPlusPublicKeyParameters)publicKey;
			byte[] encoding = @params.GetEncoded();
			AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(Utils.SphincsPlusOidLookup(@params.Parameters));
			return new SubjectPublicKeyInfo(algorithmIdentifier, encoding);
		}
		else if (publicKey is SaberPublicKeyParameters) {
			SaberPublicKeyParameters @params = (SaberPublicKeyParameters)publicKey;
			byte[] encoding = @params.GetEncoded();
			AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(Utils.SaberOidLookup(@params.Parameters));
			return new SubjectPublicKeyInfo(algorithmIdentifier, new DerSequence(new DerOctetString(encoding)));
		}
		else if (publicKey is NtruPublicKeyParameters) {
			NtruPublicKeyParameters @params = (NtruPublicKeyParameters)publicKey;
			byte[] encoding = @params.GetEncoded();
			AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(Utils.NtruOidLookup(@params.Parameters));
			return new SubjectPublicKeyInfo(algorithmIdentifier, encoding);
		}
		else if (publicKey is FalconPublicKeyParameters) {
			FalconPublicKeyParameters @params = (FalconPublicKeyParameters)publicKey;
			byte[] encoding = @params.GetH();
			AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(Utils.FalconOidLookup(@params.Parameters));
			byte[] keyEnc = new byte[encoding.Length + 1];
			keyEnc[0] = (byte)(0x00 + @params.Parameters.LogN);
			JavaSystem.Arraycopy(encoding, 0, keyEnc, 1, encoding.Length);
			return new SubjectPublicKeyInfo(algorithmIdentifier, keyEnc);
		}
		else if (publicKey is NtruLPRimePublicKeyParameters) {
			NtruLPRimePublicKeyParameters @params = (NtruLPRimePublicKeyParameters)publicKey;
			byte[] encoding = @params.GetEncoded();
			AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(Utils.NtrulprimeOidLookup(@params.Parameters));
			return new SubjectPublicKeyInfo(algorithmIdentifier, new DerOctetString(encoding));
		}
		else if (publicKey is SNtruPrimePublicKeyParameters) {
			SNtruPrimePublicKeyParameters @params = (SNtruPrimePublicKeyParameters)publicKey;
			byte[] encoding = @params.GetEncoded();
			AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(Utils.SntruprimeOidLookup(@params.Parameters));
			return new SubjectPublicKeyInfo(algorithmIdentifier, new DerOctetString(encoding));
		}
		else if (publicKey is DilithiumPublicKeyParameters) {
			DilithiumPublicKeyParameters @params = (DilithiumPublicKeyParameters)publicKey;
			AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(Utils.DilithiumOidLookup(@params.Parameters));
			return new SubjectPublicKeyInfo(algorithmIdentifier, @params.GetEncoded());
		}
		else if (publicKey is BikePublicKeyParameters) {
			BikePublicKeyParameters @params = (BikePublicKeyParameters)publicKey;
			byte[] encoding = @params.GetEncoded();
			AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(Utils.BikeOidLookup(@params.Parameters));
			return new SubjectPublicKeyInfo(algorithmIdentifier, encoding);
		}
		else if (publicKey is HqcPublicKeyParameters) {
			HqcPublicKeyParameters @params = (HqcPublicKeyParameters)publicKey;
			byte[] encoding = @params.GetEncoded();
			AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(Utils.HqcOidLookup(@params.Parameters));
			return new SubjectPublicKeyInfo(algorithmIdentifier, encoding);
		}
		else if (publicKey is MayoPublicKeyParameters) {
			MayoPublicKeyParameters @params = (MayoPublicKeyParameters)publicKey;
			byte[] encoding = @params.GetEncoded();
			AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(Utils.MayoOidLookup(@params.GetParameters()));
			// the key itself is the BIT STRING, the form oqs-provider writes under the OQS identifiers
			return new SubjectPublicKeyInfo(algorithmIdentifier, encoding);
		}
		else if (publicKey is SnovaPublicKeyParameters) {
			SnovaPublicKeyParameters @params = (SnovaPublicKeyParameters)publicKey;
			byte[] encoding = @params.GetEncoded();
			AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(Utils.SnovaOidLookup(@params.GetParameters()));
			// for every set the key itself is the BIT STRING, the form oqs-provider writes
			return new SubjectPublicKeyInfo(algorithmIdentifier, encoding);
		}
		else if (publicKey is NtruPlusPublicKeyParameters) {
			NtruPlusPublicKeyParameters @params = (NtruPlusPublicKeyParameters)publicKey;
			byte[] encoding = @params.GetEncoded();
			AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(Utils.NtruPlusOidLookup(@params.GetParameters()));
			return new SubjectPublicKeyInfo(algorithmIdentifier, new DerOctetString(encoding));
		}
		else if (publicKey is AIMerPublicKeyParameters) {
			AIMerPublicKeyParameters @params = (AIMerPublicKeyParameters)publicKey;
			byte[] encoding = @params.GetEncoded();
			AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(Utils.AimerOidLookup(@params.GetParameters()));
			return new SubjectPublicKeyInfo(algorithmIdentifier, new DerOctetString(encoding));
		}
		else if (publicKey is SmaugTPublicKeyParameters) {
			SmaugTPublicKeyParameters @params = (SmaugTPublicKeyParameters)publicKey;
			byte[] encoding = @params.GetEncoded();
			AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(Utils.SmaugTOidLookup(@params.GetParameters()));
			return new SubjectPublicKeyInfo(algorithmIdentifier, new DerOctetString(encoding));
		}
		else if (publicKey is HawkPublicKeyParameters) {
			HawkPublicKeyParameters @params = (HawkPublicKeyParameters)publicKey;
			byte[] encoding = @params.GetEncoded();
			AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(Utils.HawkOidLookup(@params.GetParameters()));
			return new SubjectPublicKeyInfo(algorithmIdentifier, new DerOctetString(encoding));
		}
		else if (publicKey is FaestPublicKeyParameters) {
			FaestPublicKeyParameters @params = (FaestPublicKeyParameters)publicKey;
			byte[] encoding = @params.GetEncoded();
			AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(Utils.FaestOidLookup(@params.GetParameters()));
			return new SubjectPublicKeyInfo(algorithmIdentifier, new DerOctetString(encoding));
		}
		else if (publicKey is QruovPublicKeyParameters) {
			QruovPublicKeyParameters @params = (QruovPublicKeyParameters)publicKey;
			byte[] encoding = @params.GetEncoded();
			AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(Utils.QruovOidLookup(@params.GetParameters()));
			return new SubjectPublicKeyInfo(algorithmIdentifier, new DerOctetString(encoding));
		}
		else if (publicKey is SQIsignPublicKeyParameters) {
			SQIsignPublicKeyParameters @params = (SQIsignPublicKeyParameters)publicKey;
			byte[] encoding = @params.GetEncoded();
			AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(Utils.SqisignOidLookup(@params.GetParameters()));
			// the key itself is the BIT STRING, the form oqs-provider writes under the same identifiers
			return new SubjectPublicKeyInfo(algorithmIdentifier, encoding);
		}
		else if (publicKey is HaetaePublicKeyParameters) {
			HaetaePublicKeyParameters @params = (HaetaePublicKeyParameters)publicKey;
			byte[] encoding = @params.GetEncoded();
			AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(Utils.HaetaeOidLookup(@params.GetParameters()));
			return new SubjectPublicKeyInfo(algorithmIdentifier, new DerOctetString(encoding));
		}
		else if (publicKey is MqomPublicKeyParameters) {
			MqomPublicKeyParameters @params = (MqomPublicKeyParameters)publicKey;
			AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(Utils.MqomOidLookup(@params.GetParameters()));
			return new SubjectPublicKeyInfo(algorithmIdentifier, @params.GetEncoded());
		}
		else if (publicKey is UovPublicKeyParameters) {
			UovPublicKeyParameters @params = (UovPublicKeyParameters)publicKey;
			AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(Utils.UovOidLookup(@params.GetParameters()));
			return new SubjectPublicKeyInfo(algorithmIdentifier, @params.GetEncoded());
		}
		else if (publicKey is SDitHPublicKeyParameters) {
			SDitHPublicKeyParameters @params = (SDitHPublicKeyParameters)publicKey;
			AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(Utils.SdithOidLookup(@params.GetParameters()));
			return new SubjectPublicKeyInfo(algorithmIdentifier, @params.GetEncoded());
		}
		else {
			throw new System.IO.IOException("key parameters not recognized");
		}
	}
}
