namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using Exportable = Org.BouncyCastle.Bcpg.Sig.Exportable;
using Features = Org.BouncyCastle.Bcpg.Sig.Features;
using IAeadAlgorithmTags = Org.BouncyCastle.Bcpg.IAeadAlgorithmTags;
using ISignatureSubpacketTags = Org.BouncyCastle.Bcpg.ISignatureSubpacketTags;
using IntendedRecipientFingerprint = Org.BouncyCastle.Bcpg.Sig.IntendedRecipientFingerprint;
using IssuerFingerprint = Org.BouncyCastle.Bcpg.Sig.IssuerFingerprint;
using IssuerKeyId = Org.BouncyCastle.Bcpg.Sig.IssuerKeyId;
using KeyExpirationTime = Org.BouncyCastle.Bcpg.Sig.KeyExpirationTime;
using KeyFlags = Org.BouncyCastle.Bcpg.Sig.KeyFlags;
using NotationData = Org.BouncyCastle.Bcpg.Sig.NotationData;
using PolicyUri = Org.BouncyCastle.Bcpg.Sig.PolicyUri;
using PreferredAeadCiphersuites = Org.BouncyCastle.Bcpg.Sig.PreferredAeadCiphersuites;
using PreferredAlgorithms = Org.BouncyCastle.Bcpg.Sig.PreferredAlgorithms;
using PrimaryUserId = Org.BouncyCastle.Bcpg.Sig.PrimaryUserId;
using RegularExpression = Org.BouncyCastle.Bcpg.Sig.RegularExpression;
using Revocable = Org.BouncyCastle.Bcpg.Sig.Revocable;
using RevocationKey = Org.BouncyCastle.Bcpg.RevocationKey;
using RevocationReason = Org.BouncyCastle.Bcpg.RevocationReason;
using SignatureCreationTime = Org.BouncyCastle.Bcpg.Sig.SignatureCreationTime;
using SignatureExpirationTime = Org.BouncyCastle.Bcpg.Sig.SignatureExpirationTime;
using SignaturePacket = Org.BouncyCastle.Bcpg.SignaturePacket;
using SignatureSubpacket = Org.BouncyCastle.Bcpg.SignatureSubpacket;
using SignatureTarget = Org.BouncyCastle.Bcpg.Sig.SignatureTarget;
using SignerUserId = Org.BouncyCastle.Bcpg.Sig.SignerUserId;
using TrustSignature = Org.BouncyCastle.Bcpg.Sig.TrustSignature;

/// <summary>Container for a list of signature subpackets.</summary>
public partial class PgpSignatureSubpacketVector {
	/// <summary>
	/// Create a new <see cref="PgpSignatureSubpacketVector"/> from the given <c>Collection</c> of
	/// <see cref="SignatureSubpacket"/> items.
	/// If the collection is
	/// </summary>
	/// <param name="packets">collection of items or null</param>
	/// <returns>PGPSignatureSubpacketVector</returns>
	/// <remarks><code>null</code>, return an empty <see cref="PgpSignatureSubpacketVector"/>.</remarks>
	public static PgpSignatureSubpacketVector FromSubpackets(Collection<SignatureSubpacket> packets) {
		if (packets == null) {
			return FromSubpackets((SignatureSubpacket[])(null));
		}
		else {
			return FromSubpackets((SignatureSubpacket[])packets.ToArray<SignatureSubpacket>(new SignatureSubpacket[0]));
		}
	}

	/// <summary>
	/// Create a new <see cref="PgpSignatureSubpacketVector"/> from the given <c>SignatureSubpacket[]</c>.
	/// If the array is
	/// </summary>
	/// <param name="packets">array of items or null</param>
	/// <returns>PGPSignatureSubpacketVector</returns>
	/// <remarks><code>null</code>, return an empty <see cref="PgpSignatureSubpacketVector"/>.</remarks>
	public static PgpSignatureSubpacketVector FromSubpackets(SignatureSubpacket[] packets) {
		if (packets == null) {
			packets = new SignatureSubpacket[0];
		}
		return new PgpSignatureSubpacketVector(packets);
	}

	internal SignatureSubpacket[] packets;

	internal PgpSignatureSubpacketVector(SignatureSubpacket[] packets) {
		this.packets = packets;
	}

	public virtual SignatureSubpacket GetSubpacket(global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag type) {
		int type_ = ((int)type);
		for (int i = 0; i != packets.Length; i++) {
			if (packets[i].GetType() == type_) {
				return packets[i];
			}
		}
		return null;
	}

	/// <summary>Return true if a particular subpacket type exists.</summary>
	/// <param name="type">type to look for.</param>
	/// <returns>true if present, false otherwise.</returns>
	public virtual bool HasSubpacket(global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag type) {
		int type_ = ((int)type);
		return GetSubpacket((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(type_)) != null;
	}

	/// <summary>Return all signature subpackets of the passed in type.</summary>
	/// <param name="type">subpacket type code</param>
	/// <returns>an array of zero or more matching subpackets.</returns>
	public virtual SignatureSubpacket[] GetSubpackets(global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag type) {
		int type_ = ((int)type);
		List<object> list = new ArrayList<object>();
		for (int i = 0; i != packets.Length; i++) {
			if (packets[i].GetType() == type_) {
				list.Add(packets[i]);
			}
		}
		return (SignatureSubpacket[])list.ToArray(new SignatureSubpacket[] {  });
	}

	public virtual PgpSignatureList EmbeddedSignatures {
		get {
			SignatureSubpacket[] sigs = GetSubpackets((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.EmbeddedSignature));
			ArrayList<object> l = new ArrayList<object>();
			for (int i = 0; i < sigs.Length; i++) {
				try {
					l.Add(new PgpSignature(SignaturePacket.FromByteArray(sigs[i].GetData())));
				}
				catch (System.IO.IOException e) {
					throw new PgpException("Unable to parse signature packet: " + e.Message, e);
				}
			}
			return new PgpSignatureList((PgpSignature[])l.ToArray(new PgpSignature[l.Size()]));
		}
	}

	public virtual NotationData[] NotationDataOccurrences {
		get {
			SignatureSubpacket[] notations = GetSubpackets((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.NotationData));
			NotationData[] vals = new NotationData[notations.Length];
			for (int i = 0; i < notations.Length; i++) {
				vals[i] = (NotationData)notations[i];
			}
			return vals;
		}
	}

	/// <remarks>Deprecated. use  getNotationDataOccurrences()</remarks>
	public virtual NotationData[] NotationDataOccurences {
		get {
			return NotationDataOccurrences;
		}
	}

	/// <summary>Return all <see cref="NotationData"/> occurrences which match the given notation name.</summary>
	/// <param name="notationName">notation name</param>
	/// <returns>notations with matching name</returns>
	public virtual NotationData[] GetNotationDataOccurrences(string notationName) {
		NotationData[] notations = NotationDataOccurrences;
		List<NotationData> notationsWithName = new ArrayList<NotationData>();
		for (int i = 0; i != notations.Length; i++) {
			NotationData notation = notations[i];
			if (notation.NotationName.Equals(notationName)) {
				notationsWithName.Add(notation);
			}
		}
		return (NotationData[])notationsWithName.ToArray<NotationData>(new NotationData[0]);
	}

	public virtual long IssuerKeyId {
		get {
			SignatureSubpacket p = this.GetSubpacket((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.IssuerKeyId));
			if (p == null) {
				return 0;
			}
			return ((IssuerKeyId)p).KeyId;
		}
	}

	public virtual System.DateTime SignatureCreationTime {
		get {
			SignatureSubpacket p = this.GetSubpacket((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.CreationTime));
			if (p == null) {
				return Org.BouncyCastle.Sharpen.NetTypes.ToDateTime(null);
			}
			return Org.BouncyCastle.Sharpen.NetTypes.ToDateTime(Org.BouncyCastle.Sharpen.NetTypes.ToDate(((SignatureCreationTime)p).Time));
		}
	}

	/// <summary>
	/// Return the number of seconds a signature is valid for after its creation date. A value of zero means
	/// the signature never expires.
	/// </summary>
	/// <value>seconds a signature is valid for.</value>
	public virtual long SignatureExpirationTime {
		get {
			SignatureSubpacket p = this.GetSubpacket((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.ExpireTime));
			if (p == null) {
				return 0;
			}
			return ((SignatureExpirationTime)p).Time;
		}
	}

	/// <summary>
	/// Return the number of seconds a key is valid for after its creation date. A value of zero means
	/// the key never expires.
	/// </summary>
	/// <value>seconds a key is valid for.</value>
	public virtual long KeyExpirationTime {
		get {
			SignatureSubpacket p = this.GetSubpacket((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.KeyExpireTime));
			if (p == null) {
				return 0;
			}
			return ((KeyExpirationTime)p).Time;
		}
	}

	public virtual int[] PreferredHashAlgorithms {
		get {
			SignatureSubpacket p = this.GetSubpacket((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.PreferredHashAlgs));
			if (p == null) {
				return null;
			}
			return ((PreferredAlgorithms)p).Preferences;
		}
	}

	public virtual int[] PreferredSymmetricAlgorithms {
		get {
			SignatureSubpacket p = this.GetSubpacket((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.PreferredSymAlgs));
			if (p == null) {
				return null;
			}
			return ((PreferredAlgorithms)p).Preferences;
		}
	}

	public virtual int[] PreferredCompressionAlgorithms {
		get {
			SignatureSubpacket p = this.GetSubpacket((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.PreferredCompAlgs));
			if (p == null) {
				return null;
			}
			return ((PreferredAlgorithms)p).Preferences;
		}
	}

	/// <summary>This method is BROKEN!</summary>
	/// <value>preferred AEAD Algorithms</value>
	/// <remarks>
	/// Deprecated. use <see cref="PgpSignatureSubpacketVector.PreferredAEADCiphersuites"/> or <see cref="PgpSignatureSubpacketVector.PreferredLibrePgpEncryptionModes"/>
	/// instead.
	/// </remarks>
	public virtual int[] PreferredAeadAlgorithms {
		get {
			SignatureSubpacket p = this.GetSubpacket((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.PreferredAeadAlgorithms));
			if (p == null) {
				return null;
			}
			return ((PreferredAlgorithms)p).Preferences;
		}
	}

	/// <summary>Return the preferred AEAD ciphersuites denoted in the signature.</summary>
	/// <value>OpenPGP AEAD ciphersuites</value>
	public virtual PreferredAeadCiphersuites PreferredAEADCiphersuites {
		get {
			SignatureSubpacket p = this.GetSubpacket((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.PreferredAeadAlgorithms));
			if (p == null) {
				return null;
			}
			return (PreferredAeadCiphersuites)p;
		}
	}

	/// <summary>
	/// Return the preferred LibrePGP encryption modes denoted in the signature.
	/// Note: The LibrePGP spec states that this subpacket shall be ignored and the application
	/// shall instead assume <see cref="IAeadAlgorithmTags.Ocb"/>.
	/// </summary>
	/// <value>LibrePGP encryption modes</value>
	public virtual int[] PreferredLibrePgpEncryptionModes {
		get {
			SignatureSubpacket p = this.GetSubpacket((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.LibrepgpPreferredEncryptionModes));
			if (p == null) {
				return null;
			}
			return ((PreferredAlgorithms)p).Preferences;
		}
	}

	public virtual int KeyFlags {
		get {
			SignatureSubpacket p = this.GetSubpacket((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.KeyFlags));
			if (p == null) {
				return 0;
			}
			return ((KeyFlags)p).Flags;
		}
	}

	public virtual string SignerUserId {
		get {
			SignatureSubpacket p = this.GetSubpacket((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.SignerUserId));
			if (p == null) {
				return null;
			}
			return ((SignerUserId)p).Id;
		}
	}

	public virtual bool IsPrimaryUserId {
		get {
			PrimaryUserId primaryId = (PrimaryUserId)this.GetSubpacket((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.PrimaryUserId));
			if (primaryId != null) {
				return primaryId.IsPrimaryUserId;
			}
			return false;
		}
	}

	public virtual int[] CriticalTagNumbers {
		get {
			int count = 0;
			for (int i = 0; i != packets.Length; i++) {
				if (packets[i].IsCritical) {
					count++;
				}
			}
			int[] list = new int[count];
			count = 0;
			for (int i = 0; i != packets.Length; i++) {
				if (packets[i].IsCritical) {
					list[count++] = packets[i].GetType();
				}
			}
			return list;
		}
	}

	public virtual SignatureTarget SignatureTarget {
		get {
			SignatureSubpacket p = this.GetSubpacket((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.SignatureTarget));
			if (p == null) {
				return null;
			}
			return new SignatureTarget(p.IsCritical, p.IsLongLength, p.GetData());
		}
	}

	public virtual Features Features {
		get {
			SignatureSubpacket p = this.GetSubpacket((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.Features));
			if (p == null) {
				return null;
			}
			return new Features(p.IsCritical, p.IsLongLength, p.GetData());
		}
	}

	public virtual IssuerFingerprint IssuerFingerprint {
		get {
			SignatureSubpacket p = this.GetSubpacket((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.IssuerFingerprint));
			if (p == null) {
				return null;
			}
			return new IssuerFingerprint(p.IsCritical, p.IsLongLength, p.GetData());
		}
	}

	public virtual IntendedRecipientFingerprint IntendedRecipientFingerprint {
		get {
			SignatureSubpacket p = this.GetSubpacket((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.IntendedRecipientFingerprint));
			if (p == null) {
				return null;
			}
			return new IntendedRecipientFingerprint(p.IsCritical, p.IsLongLength, p.GetData());
		}
	}

	public virtual IntendedRecipientFingerprint[] IntendedRecipientFingerprints {
		get {
			SignatureSubpacket[] subpackets = this.GetSubpackets((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.IntendedRecipientFingerprint));
			IntendedRecipientFingerprint[] recipients = new IntendedRecipientFingerprint[subpackets.Length];
			for (int i = 0; i < recipients.Length; i++) {
				recipients[i] = new IntendedRecipientFingerprint(subpackets[i].IsCritical, subpackets[i].IsLongLength, subpackets[i].GetData());
			}
			return recipients;
		}
	}

	public virtual Exportable Exportable {
		get {
			SignatureSubpacket p = GetSubpacket((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.Exportable));
			if (p == null) {
				return null;
			}
			return new Exportable(p.IsCritical, p.IsLongLength, p.GetData());
		}
	}

	public virtual bool IsExportable {
		get {
			Exportable exportable = this.Exportable;
			return exportable == null || exportable.IsExportable;
		}
	}

	public virtual PolicyUri PolicyURI {
		get {
			SignatureSubpacket p = GetSubpacket((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.PolicyUrl));
			if (p == null) {
				return null;
			}
			return new PolicyUri(p.IsCritical, p.IsLongLength, p.GetData());
		}
	}

	public virtual PolicyUri[] PolicyURIs {
		get {
			SignatureSubpacket[] subpackets = GetSubpackets((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.PolicyUrl));
			PolicyUri[] policyURIS = new PolicyUri[subpackets.Length];
			for (int i = 0; i < subpackets.Length; i++) {
				SignatureSubpacket p = subpackets[i];
				policyURIS[i] = new PolicyUri(p.IsCritical, p.IsLongLength, p.GetData());
			}
			return policyURIS;
		}
	}

	public virtual RegularExpression RegularExpression {
		get {
			SignatureSubpacket p = GetSubpacket((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.RegExp));
			if (p == null) {
				return null;
			}
			return new RegularExpression(p.IsCritical, p.IsLongLength, p.GetData());
		}
	}

	public virtual RegularExpression[] RegularExpressions {
		get {
			SignatureSubpacket[] subpackets = GetSubpackets((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.RegExp));
			RegularExpression[] regexes = new RegularExpression[subpackets.Length];
			for (int i = 0; i < regexes.Length; i++) {
				SignatureSubpacket p = subpackets[i];
				regexes[i] = new RegularExpression(p.IsCritical, p.IsLongLength, p.GetData());
			}
			return regexes;
		}
	}

	public virtual Revocable Revocable {
		get {
			SignatureSubpacket p = GetSubpacket((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.Revocable));
			if (p == null) {
				return null;
			}
			return new Revocable(p.IsCritical, p.IsLongLength, p.GetData());
		}
	}

	public virtual bool IsRevocable {
		get {
			Revocable revocable = this.Revocable;
			return revocable == null || revocable.IsRevocable;
		}
	}

	public virtual RevocationKey[] RevocationKeys {
		get {
			SignatureSubpacket[] subpackets = GetSubpackets((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.RevocationKey));
			RevocationKey[] revocationKeys = new RevocationKey[subpackets.Length];
			for (int i = 0; i < revocationKeys.Length; i++) {
				revocationKeys[i] = new RevocationKey(subpackets[i].IsCritical, subpackets[i].IsLongLength, subpackets[i].GetData());
			}
			return revocationKeys;
		}
	}

	public virtual RevocationReason RevocationReason {
		get {
			SignatureSubpacket p = GetSubpacket((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.RevocationReason));
			if (p == null) {
				return null;
			}
			return new RevocationReason(p.IsCritical, p.IsLongLength, p.GetData());
		}
	}

	public virtual TrustSignature Trust {
		get {
			SignatureSubpacket p = GetSubpacket((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.TrustSig));
			if (p == null) {
				return null;
			}
			return new TrustSignature(p.IsCritical, p.IsLongLength, p.GetData());
		}
	}

	/// <summary>Return the number of packets this vector contains.</summary>
	/// <returns>size of the packet vector.</returns>
	public virtual int Count {
		get {
			return packets.Length;
		}
	}

	internal virtual SignatureSubpacket[] ToSubpacketArray() {
		return packets;
	}

	/// <summary>Return a copy of the subpackets in this vector.</summary>
	/// <returns>an array containing the vector subpackets in order.</returns>
	public virtual SignatureSubpacket[] ToArray() {
		SignatureSubpacket[] rv = new SignatureSubpacket[packets.Length];
		JavaSystem.Arraycopy(packets, 0, rv, 0, rv.Length);
		return rv;
	}
}
