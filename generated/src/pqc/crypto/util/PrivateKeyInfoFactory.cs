namespace Org.BouncyCastle.Pqc.Crypto.Utilities;

using Org.BouncyCastle.Sharpen;
using AIMerPrivateKeyParameters = Org.BouncyCastle.Pqc.Crypto.Aimer.AIMerPrivateKeyParameters;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Set = Org.BouncyCastle.Asn1.Asn1Set;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using BikePrivateKeyParameters = Org.BouncyCastle.Pqc.Crypto.Bike.BikePrivateKeyParameters;
using DerOctetString = Org.BouncyCastle.Asn1.DerOctetString;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DilithiumPrivateKeyParameters = Org.BouncyCastle.Pqc.Crypto.Crystals.Dilithium.DilithiumPrivateKeyParameters;
using DilithiumPublicKeyParameters = Org.BouncyCastle.Pqc.Crypto.Crystals.Dilithium.DilithiumPublicKeyParameters;
using FaestPrivateKeyParameters = Org.BouncyCastle.Pqc.Crypto.Faest.FaestPrivateKeyParameters;
using FalconPrivateKey = Org.BouncyCastle.Pqc.Asn1.FalconPrivateKey;
using FalconPrivateKeyParameters = Org.BouncyCastle.Pqc.Crypto.Falcon.FalconPrivateKeyParameters;
using FalconPublicKey = Org.BouncyCastle.Pqc.Asn1.FalconPublicKey;
using HaetaePrivateKeyParameters = Org.BouncyCastle.Pqc.Crypto.Haetae.HaetaePrivateKeyParameters;
using HawkPrivateKeyParameters = Org.BouncyCastle.Pqc.Legacy.Hawk.HawkPrivateKeyParameters;
using HqcPrivateKeyParameters = Org.BouncyCastle.Pqc.Crypto.Hqc.HqcPrivateKeyParameters;
using MayoPrivateKeyParameters = Org.BouncyCastle.Pqc.Crypto.Mayo.MayoPrivateKeyParameters;
using MqomPrivateKeyParameters = Org.BouncyCastle.Pqc.Crypto.Mqom.MqomPrivateKeyParameters;
using NHPrivateKeyParameters = Org.BouncyCastle.Pqc.Crypto.Newhope.NHPrivateKeyParameters;
using NtruLPRimePrivateKeyParameters = Org.BouncyCastle.Pqc.Crypto.NtruPrime.NtruLPRimePrivateKeyParameters;
using NtruPlusPrivateKeyParameters = Org.BouncyCastle.Pqc.Crypto.Ntruplus.NtruPlusPrivateKeyParameters;
using NtruPrivateKeyParameters = Org.BouncyCastle.Pqc.Crypto.Ntru.NtruPrivateKeyParameters;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;
using IPqcObjectIdentifiers = Org.BouncyCastle.Pqc.Asn1.IPqcObjectIdentifiers;
using PrivateKeyInfo = Org.BouncyCastle.Asn1.Pkcs.PrivateKeyInfo;
using QruovPrivateKeyParameters = Org.BouncyCastle.Pqc.Crypto.Qruov.QruovPrivateKeyParameters;
using SDitHPrivateKeyParameters = Org.BouncyCastle.Pqc.Crypto.Sdith.SDitHPrivateKeyParameters;
using SNtruPrimePrivateKeyParameters = Org.BouncyCastle.Pqc.Crypto.NtruPrime.SNtruPrimePrivateKeyParameters;
using SQIsignPrivateKeyParameters = Org.BouncyCastle.Pqc.Crypto.Sqisign.SQIsignPrivateKeyParameters;
using SaberPrivateKeyParameters = Org.BouncyCastle.Pqc.Crypto.Saber.SaberPrivateKeyParameters;
using SmaugTPrivateKeyParameters = Org.BouncyCastle.Pqc.Crypto.Smaugt.SmaugTPrivateKeyParameters;
using SnovaPrivateKeyParameters = Org.BouncyCastle.Pqc.Crypto.Snova.SnovaPrivateKeyParameters;
using Sphincs256KeyParams = Org.BouncyCastle.Pqc.Asn1.Sphincs256KeyParams;
using SphincsPlusPrivateKeyParameters = Org.BouncyCastle.Pqc.Crypto.SphincsPlus.SphincsPlusPrivateKeyParameters;
using SphincsPrivateKeyParameters = Org.BouncyCastle.Pqc.Crypto.Sphincs.SphincsPrivateKeyParameters;
using UovPrivateKeyParameters = Org.BouncyCastle.Pqc.Crypto.Uov.UovPrivateKeyParameters;

/// <summary>Factory to create ASN.1 private key info objects from lightweight private keys.</summary>
public partial class PrivateKeyInfoFactory {
	private PrivateKeyInfoFactory() {
	}

	/// <summary>Create a PrivateKeyInfo representation of a private key.</summary>
	/// <param name="privateKey">the key to be encoded into the info object.</param>
	/// <returns>the appropriate PrivateKeyInfo</returns>
	/// <remarks>Throws <c>java.io.IOException</c> on an error encoding the key</remarks>
	public static PrivateKeyInfo CreatePrivateKeyInfo(AsymmetricKeyParameter privateKey) {
		return CreatePrivateKeyInfo(privateKey, null);
	}

	/// <summary>Create a PrivateKeyInfo representation of a private key with attributes.</summary>
	/// <param name="privateKey">the key to be encoded into the info object.</param>
	/// <param name="attributes">the set of attributes to be included.</param>
	/// <returns>the appropriate PrivateKeyInfo</returns>
	/// <remarks>Throws <c>java.io.IOException</c> on an error encoding the key</remarks>
	public static PrivateKeyInfo CreatePrivateKeyInfo(AsymmetricKeyParameter privateKey, Asn1Set attributes) {
		if (privateKey is SphincsPrivateKeyParameters) {
			SphincsPrivateKeyParameters @params = (SphincsPrivateKeyParameters)privateKey;
			AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(IPqcObjectIdentifiers.sphincs256, new Sphincs256KeyParams(Utils.Sphincs256LookupTreeAlgID(@params.GetTreeDigest())));
			return new PrivateKeyInfo(algorithmIdentifier, new DerOctetString(@params.KeyData));
		}
		else if (privateKey is NHPrivateKeyParameters) {
			NHPrivateKeyParameters @params = (NHPrivateKeyParameters)privateKey;
			AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(IPqcObjectIdentifiers.newHope);
			short[] privateKeyData = @params.SecData;
			byte[] octets = new byte[privateKeyData.Length * 2];
			for (int i = 0; i != privateKeyData.Length; i++) {
				Pack.ShortToLittleEndian(privateKeyData[i], octets, i * 2);
			}
			return new PrivateKeyInfo(algorithmIdentifier, new DerOctetString(octets));
		}
		else if (privateKey is SphincsPlusPrivateKeyParameters) {
			SphincsPlusPrivateKeyParameters @params = (SphincsPlusPrivateKeyParameters)privateKey;
			AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(Utils.SphincsPlusOidLookup(@params.Parameters));
			return new PrivateKeyInfo(algorithmIdentifier, new DerOctetString(@params.GetEncoded()), attributes, @params.GetPublicKey());
		}
		else if (privateKey is SaberPrivateKeyParameters) {
			SaberPrivateKeyParameters @params = (SaberPrivateKeyParameters)privateKey;
			byte[] encoding = @params.GetEncoded();
			AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(Utils.SaberOidLookup(@params.Parameters));
			return new PrivateKeyInfo(algorithmIdentifier, new DerOctetString(encoding), attributes);
		}
		else if (privateKey is NtruPrivateKeyParameters) {
			NtruPrivateKeyParameters @params = (NtruPrivateKeyParameters)privateKey;
			byte[] encoding = @params.GetEncoded();
			AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(Utils.NtruOidLookup(@params.Parameters));
			return new PrivateKeyInfo(algorithmIdentifier, new DerOctetString(encoding), attributes);
		}
		else if (privateKey is FalconPrivateKeyParameters) {
			FalconPrivateKeyParameters @params = (FalconPrivateKeyParameters)privateKey;
			AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(Utils.FalconOidLookup(@params.Parameters));
			FalconPublicKey falconPub = new FalconPublicKey(@params.GetPublicKey());
			FalconPrivateKey falconPriv = new FalconPrivateKey(0, @params.SpolyLittleF, @params.GetG(), @params.SpolyBigF, falconPub);
			return new PrivateKeyInfo(algorithmIdentifier, falconPriv, attributes);
		}
		else if (privateKey is NtruLPRimePrivateKeyParameters) {
			NtruLPRimePrivateKeyParameters @params = (NtruLPRimePrivateKeyParameters)privateKey;
			Asn1EncodableVector v = new Asn1EncodableVector();
			v.Add(new DerOctetString(@params.Enca));
			v.Add(new DerOctetString(@params.GetPk()));
			v.Add(new DerOctetString(@params.GetRho()));
			v.Add(new DerOctetString(@params.Hash));
			AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(Utils.NtrulprimeOidLookup(@params.Parameters));
			return new PrivateKeyInfo(algorithmIdentifier, new DerSequence(v), attributes);
		}
		else if (privateKey is SNtruPrimePrivateKeyParameters) {
			SNtruPrimePrivateKeyParameters @params = (SNtruPrimePrivateKeyParameters)privateKey;
			Asn1EncodableVector v = new Asn1EncodableVector();
			v.Add(new DerOctetString(@params.F));
			v.Add(new DerOctetString(@params.Ginv));
			v.Add(new DerOctetString(@params.GetPk()));
			v.Add(new DerOctetString(@params.GetRho()));
			v.Add(new DerOctetString(@params.GetHash()));
			AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(Utils.SntruprimeOidLookup(@params.Parameters));
			return new PrivateKeyInfo(algorithmIdentifier, new DerSequence(v), attributes);
		}
		else if (privateKey is DilithiumPrivateKeyParameters) {
			DilithiumPrivateKeyParameters @params = (DilithiumPrivateKeyParameters)privateKey;
			AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(Utils.DilithiumOidLookup(@params.Parameters));
			DilithiumPublicKeyParameters pubParams = @params.GetPublicKeyParameters();
			return new PrivateKeyInfo(algorithmIdentifier, new DerOctetString(@params.GetEncoded()), attributes, pubParams.GetEncoded());
		}
		else if (privateKey is BikePrivateKeyParameters) {
			BikePrivateKeyParameters @params = (BikePrivateKeyParameters)privateKey;
			AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(Utils.BikeOidLookup(@params.Parameters));
			byte[] encoding = @params.GetEncoded();
			return new PrivateKeyInfo(algorithmIdentifier, new DerOctetString(encoding), attributes);
		}
		else if (privateKey is HqcPrivateKeyParameters) {
			HqcPrivateKeyParameters @params = (HqcPrivateKeyParameters)privateKey;
			AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(Utils.HqcOidLookup(@params.Parameters));
			byte[] encoding = @params.GetEncoded();
			return new PrivateKeyInfo(algorithmIdentifier, new DerOctetString(encoding), attributes);
		}
		else if (privateKey is MayoPrivateKeyParameters) {
			MayoPrivateKeyParameters @params = (MayoPrivateKeyParameters)privateKey;
			AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(Utils.MayoOidLookup(@params.GetParameters()));
			byte[] encoding = @params.GetEncoded();
			return new PrivateKeyInfo(algorithmIdentifier, new DerOctetString(encoding), attributes);
		}
		else if (privateKey is SnovaPrivateKeyParameters) {
			SnovaPrivateKeyParameters @params = (SnovaPrivateKeyParameters)privateKey;
			AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(Utils.SnovaOidLookup(@params.GetParameters()));
			byte[] encoding = @params.GetEncoded();
			return new PrivateKeyInfo(algorithmIdentifier, new DerOctetString(encoding), attributes);
		}
		else if (privateKey is NtruPlusPrivateKeyParameters) {
			NtruPlusPrivateKeyParameters @params = (NtruPlusPrivateKeyParameters)privateKey;
			AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(Utils.NtruPlusOidLookup(@params.GetParameters()));
			byte[] encoding = @params.GetEncoded();
			return new PrivateKeyInfo(algorithmIdentifier, new DerOctetString(encoding), attributes);
		}
		else if (privateKey is AIMerPrivateKeyParameters) {
			AIMerPrivateKeyParameters @params = (AIMerPrivateKeyParameters)privateKey;
			AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(Utils.AimerOidLookup(@params.GetParameters()));
			byte[] encoding = @params.GetEncoded();
			return new PrivateKeyInfo(algorithmIdentifier, new DerOctetString(encoding), attributes);
		}
		else if (privateKey is SmaugTPrivateKeyParameters) {
			SmaugTPrivateKeyParameters @params = (SmaugTPrivateKeyParameters)privateKey;
			AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(Utils.SmaugTOidLookup(@params.GetParameters()));
			byte[] encoding = @params.GetEncoded();
			return new PrivateKeyInfo(algorithmIdentifier, new DerOctetString(encoding), attributes);
		}
		else if (privateKey is FaestPrivateKeyParameters) {
			FaestPrivateKeyParameters @params = (FaestPrivateKeyParameters)privateKey;
			AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(Utils.FaestOidLookup(@params.GetParameters()));
			byte[] encoding = @params.GetEncoded();
			return new PrivateKeyInfo(algorithmIdentifier, new DerOctetString(encoding), attributes);
		}
		else if (privateKey is QruovPrivateKeyParameters) {
			QruovPrivateKeyParameters @params = (QruovPrivateKeyParameters)privateKey;
			AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(Utils.QruovOidLookup(@params.GetParameters()));
			byte[] encoding = @params.GetEncoded();
			return new PrivateKeyInfo(algorithmIdentifier, new DerOctetString(encoding), attributes);
		}
		else if (privateKey is SQIsignPrivateKeyParameters) {
			SQIsignPrivateKeyParameters @params = (SQIsignPrivateKeyParameters)privateKey;
			AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(Utils.SqisignOidLookup(@params.GetParameters()));
			byte[] encoding = @params.GetEncoded();
			return new PrivateKeyInfo(algorithmIdentifier, new DerOctetString(encoding), attributes);
		}
		else if (privateKey is HaetaePrivateKeyParameters) {
			HaetaePrivateKeyParameters @params = (HaetaePrivateKeyParameters)privateKey;
			AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(Utils.HaetaeOidLookup(@params.GetParameters()));
			byte[] encoding = @params.GetEncoded();
			return new PrivateKeyInfo(algorithmIdentifier, new DerOctetString(encoding), attributes);
		}
		else if (privateKey is HawkPrivateKeyParameters) {
			HawkPrivateKeyParameters @params = (HawkPrivateKeyParameters)privateKey;
			AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(Utils.HawkOidLookup(@params.GetParameters()));
			byte[] encoding = @params.GetEncoded();
			return new PrivateKeyInfo(algorithmIdentifier, new DerOctetString(encoding), attributes);
		}
		else if (privateKey is MqomPrivateKeyParameters) {
			MqomPrivateKeyParameters @params = (MqomPrivateKeyParameters)privateKey;
			AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(Utils.MqomOidLookup(@params.GetParameters()));
			return new PrivateKeyInfo(algorithmIdentifier, @params.GetEncoded(), attributes);
		}
		else if (privateKey is UovPrivateKeyParameters) {
			UovPrivateKeyParameters @params = (UovPrivateKeyParameters)privateKey;
			AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(Utils.UovOidLookup(@params.GetParameters()));
			return new PrivateKeyInfo(algorithmIdentifier, @params.GetEncoded(), attributes);
		}
		else if (privateKey is SDitHPrivateKeyParameters) {
			SDitHPrivateKeyParameters @params = (SDitHPrivateKeyParameters)privateKey;
			AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(Utils.SdithOidLookup(@params.GetParameters()));
			return new PrivateKeyInfo(algorithmIdentifier, @params.GetEncoded(), attributes);
		}
		else {
			throw new System.IO.IOException("key parameters not recognized");
		}
	}
}
