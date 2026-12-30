namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using Exportable = Org.BouncyCastle.Bcpg.Sig.Exportable;
using Features = Org.BouncyCastle.Bcpg.Sig.Features;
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

/*
 * Container for a list of signature subpackets.
 */
public partial class PgpSignatureSubpacketVector {
	/*
	 * Create a new {@link PGPSignatureSubpacketVector} from the given {@link Collection} of
	 * {@link SignatureSubpacket} items.
	 * If the collection is <pre>null</pre>, return an empty {@link PGPSignatureSubpacketVector}.
	 *
	 * @param packets collection of items or null
	 * @return PGPSignatureSubpacketVector
	 */
	public static PgpSignatureSubpacketVector FromSubpackets(Collection<SignatureSubpacket> packets) {
		if (packets == null) {
			return FromSubpackets((SignatureSubpacket[])(null));
		}
		else {
			return FromSubpackets((SignatureSubpacket[])packets.ToArray<SignatureSubpacket>(new SignatureSubpacket[0]));
		}
	}

	/*
	 * Create a new {@link PGPSignatureSubpacketVector} from the given {@link SignatureSubpacket[]}.
	 * If the array is <pre>null</pre>, return an empty {@link PGPSignatureSubpacketVector}.
	 *
	 * @param packets array of items or null
	 * @return PGPSignatureSubpacketVector
	 */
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

	/*
	 * Return true if a particular subpacket type exists.
	 *
	 * @param type type to look for.
	 * @return true if present, false otherwise.
	 */
	public virtual bool HasSubpacket(global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag type) {
		int type_ = ((int)type);
		return GetSubpacket((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(type_)) != null;
	}

	/*
	 * Return all signature subpackets of the passed in type.
	 *
	 * @param type subpacket type code
	 * @return an array of zero or more matching subpackets.
	 */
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

	public virtual PgpSignatureList GetEmbeddedSignatures() {
		SignatureSubpacket[] sigs = GetSubpackets((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.EMBEDDED_SIGNATURE));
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

	public virtual NotationData[] GetNotationDataOccurrences() {
		SignatureSubpacket[] notations = GetSubpackets((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.NOTATION_DATA));
		NotationData[] vals = new NotationData[notations.Length];
		for (int i = 0; i < notations.Length; i++) {
			vals[i] = (NotationData)notations[i];
		}
		return vals;
	}

	/*
	 * @deprecated use  getNotationDataOccurrences()
	 */
	public virtual NotationData[] GetNotationDataOccurences() {
		return GetNotationDataOccurrences();
	}

	/*
	 * Return all {@link NotationData} occurrences which match the given notation name.
	 *
	 * @param notationName notation name
	 * @return notations with matching name
	 */
	public virtual NotationData[] GetNotationDataOccurrences(string notationName) {
		NotationData[] notations = GetNotationDataOccurrences();
		List<NotationData> notationsWithName = new ArrayList<NotationData>();
		for (int i = 0; i != notations.Length; i++) {
			NotationData notation = notations[i];
			if (notation.GetNotationName().Equals(notationName)) {
				notationsWithName.Add(notation);
			}
		}
		return (NotationData[])notationsWithName.ToArray<NotationData>(new NotationData[0]);
	}

	public virtual long GetIssuerKeyId() {
		SignatureSubpacket p = this.GetSubpacket((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.ISSUER_KEY_ID));
		if (p == null) {
			return 0;
		}
		return ((IssuerKeyId)p).KeyId;
	}

	public virtual System.DateTime GetSignatureCreationTime() {
		SignatureSubpacket p = this.GetSubpacket((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.CREATION_TIME));
		if (p == null) {
			return Org.BouncyCastle.Sharpen.NetTypes.ToDateTime(null);
		}
		return Org.BouncyCastle.Sharpen.NetTypes.ToDateTime(Org.BouncyCastle.Sharpen.NetTypes.ToDate(((SignatureCreationTime)p).GetTime()));
	}

	/*
	 * Return the number of seconds a signature is valid for after its creation date. A value of zero means
	 * the signature never expires.
	 *
	 * @return seconds a signature is valid for.
	 */
	public virtual long GetSignatureExpirationTime() {
		SignatureSubpacket p = this.GetSubpacket((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.EXPIRE_TIME));
		if (p == null) {
			return 0;
		}
		return ((SignatureExpirationTime)p).Time;
	}

	/*
	 * Return the number of seconds a key is valid for after its creation date. A value of zero means
	 * the key never expires.
	 *
	 * @return seconds a key is valid for.
	 */
	public virtual long GetKeyExpirationTime() {
		SignatureSubpacket p = this.GetSubpacket((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.KEY_EXPIRE_TIME));
		if (p == null) {
			return 0;
		}
		return ((KeyExpirationTime)p).Time;
	}

	public virtual int[] GetPreferredHashAlgorithms() {
		SignatureSubpacket p = this.GetSubpacket((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.PREFERRED_HASH_ALGS));
		if (p == null) {
			return null;
		}
		return ((PreferredAlgorithms)p).GetPreferences();
	}

	public virtual int[] GetPreferredSymmetricAlgorithms() {
		SignatureSubpacket p = this.GetSubpacket((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.PREFERRED_SYM_ALGS));
		if (p == null) {
			return null;
		}
		return ((PreferredAlgorithms)p).GetPreferences();
	}

	public virtual int[] GetPreferredCompressionAlgorithms() {
		SignatureSubpacket p = this.GetSubpacket((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.PREFERRED_COMP_ALGS));
		if (p == null) {
			return null;
		}
		return ((PreferredAlgorithms)p).GetPreferences();
	}

	/*
	 * This method is BROKEN!
	 * @deprecated use {@link #getPreferredAEADCiphersuites()} or {@link #getPreferredLibrePgpEncryptionModes()}
	 * instead.
	 * @return preferred AEAD Algorithms
	 */
	public virtual int[] GetPreferredAeadAlgorithms() {
		SignatureSubpacket p = this.GetSubpacket((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.PREFERRED_AEAD_ALGORITHMS));
		if (p == null) {
			return null;
		}
		return ((PreferredAlgorithms)p).GetPreferences();
	}

	/*
	 * Return the preferred AEAD ciphersuites denoted in the signature.
	 *
	 * @return OpenPGP AEAD ciphersuites
	 */
	public virtual PreferredAeadCiphersuites GetPreferredAEADCiphersuites() {
		SignatureSubpacket p = this.GetSubpacket((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.PREFERRED_AEAD_ALGORITHMS));
		if (p == null) {
			return null;
		}
		return (PreferredAeadCiphersuites)p;
	}

	/*
	 * Return the preferred LibrePGP encryption modes denoted in the signature.
	 * Note: The LibrePGP spec states that this subpacket shall be ignored and the application
	 * shall instead assume {@link org.bouncycastle.bcpg.AEADAlgorithmTags#OCB}.
	 *
	 * @return LibrePGP encryption modes
	 */
	public virtual int[] GetPreferredLibrePgpEncryptionModes() {
		SignatureSubpacket p = this.GetSubpacket((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.LIBREPGP_PREFERRED_ENCRYPTION_MODES));
		if (p == null) {
			return null;
		}
		return ((PreferredAlgorithms)p).GetPreferences();
	}

	public virtual int GetKeyFlags() {
		SignatureSubpacket p = this.GetSubpacket((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.KEY_FLAGS));
		if (p == null) {
			return 0;
		}
		return ((KeyFlags)p).Flags;
	}

	public virtual string GetSignerUserId() {
		SignatureSubpacket p = this.GetSubpacket((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.SIGNER_USER_ID));
		if (p == null) {
			return null;
		}
		return ((SignerUserId)p).GetId();
	}

	public virtual bool IsPrimaryUserId() {
		PrimaryUserId primaryId = (PrimaryUserId)this.GetSubpacket((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.PRIMARY_USER_ID));
		if (primaryId != null) {
			return primaryId.IsPrimaryUserId();
		}
		return false;
	}

	public virtual int[] GetCriticalTagNumbers() {
		int count = 0;
		for (int i = 0; i != packets.Length; i++) {
			if (packets[i].IsCritical()) {
				count++;
			}
		}
		int[] list = new int[count];
		count = 0;
		for (int i = 0; i != packets.Length; i++) {
			if (packets[i].IsCritical()) {
				list[count++] = packets[i].GetType();
			}
		}
		return list;
	}

	public virtual SignatureTarget GetSignatureTarget() {
		SignatureSubpacket p = this.GetSubpacket((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.SIGNATURE_TARGET));
		if (p == null) {
			return null;
		}
		return new SignatureTarget(p.IsCritical(), p.IsLongLength(), p.GetData());
	}

	public virtual Features GetFeatures() {
		SignatureSubpacket p = this.GetSubpacket((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.FEATURES));
		if (p == null) {
			return null;
		}
		return new Features(p.IsCritical(), p.IsLongLength(), p.GetData());
	}

	public virtual IssuerFingerprint GetIssuerFingerprint() {
		SignatureSubpacket p = this.GetSubpacket((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.ISSUER_FINGERPRINT));
		if (p == null) {
			return null;
		}
		return new IssuerFingerprint(p.IsCritical(), p.IsLongLength(), p.GetData());
	}

	public virtual IntendedRecipientFingerprint GetIntendedRecipientFingerprint() {
		SignatureSubpacket p = this.GetSubpacket((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.INTENDED_RECIPIENT_FINGERPRINT));
		if (p == null) {
			return null;
		}
		return new IntendedRecipientFingerprint(p.IsCritical(), p.IsLongLength(), p.GetData());
	}

	public virtual IntendedRecipientFingerprint[] GetIntendedRecipientFingerprints() {
		SignatureSubpacket[] subpackets = this.GetSubpackets((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.INTENDED_RECIPIENT_FINGERPRINT));
		IntendedRecipientFingerprint[] recipients = new IntendedRecipientFingerprint[subpackets.Length];
		for (int i = 0; i < recipients.Length; i++) {
			recipients[i] = new IntendedRecipientFingerprint(subpackets[i].IsCritical(), subpackets[i].IsLongLength(), subpackets[i].GetData());
		}
		return recipients;
	}

	public virtual Exportable GetExportable() {
		SignatureSubpacket p = GetSubpacket((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.EXPORTABLE));
		if (p == null) {
			return null;
		}
		return new Exportable(p.IsCritical(), p.IsLongLength(), p.GetData());
	}

	public virtual bool IsExportable() {
		Exportable exportable = GetExportable();
		return exportable == null || exportable.IsExportable();
	}

	public virtual PolicyUri GetPolicyURI() {
		SignatureSubpacket p = GetSubpacket((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.POLICY_URL));
		if (p == null) {
			return null;
		}
		return new PolicyUri(p.IsCritical(), p.IsLongLength(), p.GetData());
	}

	public virtual PolicyUri[] GetPolicyURIs() {
		SignatureSubpacket[] subpackets = GetSubpackets((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.POLICY_URL));
		PolicyUri[] policyURIS = new PolicyUri[subpackets.Length];
		for (int i = 0; i < subpackets.Length; i++) {
			SignatureSubpacket p = subpackets[i];
			policyURIS[i] = new PolicyUri(p.IsCritical(), p.IsLongLength(), p.GetData());
		}
		return policyURIS;
	}

	public virtual RegularExpression GetRegularExpression() {
		SignatureSubpacket p = GetSubpacket((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.REG_EXP));
		if (p == null) {
			return null;
		}
		return new RegularExpression(p.IsCritical(), p.IsLongLength(), p.GetData());
	}

	public virtual RegularExpression[] GetRegularExpressions() {
		SignatureSubpacket[] subpackets = GetSubpackets((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.REG_EXP));
		RegularExpression[] regexes = new RegularExpression[subpackets.Length];
		for (int i = 0; i < regexes.Length; i++) {
			SignatureSubpacket p = subpackets[i];
			regexes[i] = new RegularExpression(p.IsCritical(), p.IsLongLength(), p.GetData());
		}
		return regexes;
	}

	public virtual Revocable GetRevocable() {
		SignatureSubpacket p = GetSubpacket((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.REVOCABLE));
		if (p == null) {
			return null;
		}
		return new Revocable(p.IsCritical(), p.IsLongLength(), p.GetData());
	}

	public virtual bool IsRevocable() {
		Revocable revocable = GetRevocable();
		return revocable == null || revocable.IsRevocable();
	}

	public virtual RevocationKey[] GetRevocationKeys() {
		SignatureSubpacket[] subpackets = GetSubpackets((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.REVOCATION_KEY));
		RevocationKey[] revocationKeys = new RevocationKey[subpackets.Length];
		for (int i = 0; i < revocationKeys.Length; i++) {
			revocationKeys[i] = new RevocationKey(subpackets[i].IsCritical(), subpackets[i].IsLongLength(), subpackets[i].GetData());
		}
		return revocationKeys;
	}

	public virtual RevocationReason GetRevocationReason() {
		SignatureSubpacket p = GetSubpacket((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.REVOCATION_REASON));
		if (p == null) {
			return null;
		}
		return new RevocationReason(p.IsCritical(), p.IsLongLength(), p.GetData());
	}

	public virtual TrustSignature GetTrust() {
		SignatureSubpacket p = GetSubpacket((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.TRUST_SIG));
		if (p == null) {
			return null;
		}
		return new TrustSignature(p.IsCritical(), p.IsLongLength(), p.GetData());
	}

	/*
	 * Return the number of packets this vector contains.
	 *
	 * @return size of the packet vector.
	 */
	public virtual int Count {
		get {
			return packets.Length;
		}
	}

	internal virtual SignatureSubpacket[] ToSubpacketArray() {
		return packets;
	}

	/*
	 * Return a copy of the subpackets in this vector.
	 *
	 * @return an array containing the vector subpackets in order.
	 */
	public virtual SignatureSubpacket[] ToArray() {
		SignatureSubpacket[] rv = new SignatureSubpacket[packets.Length];
		JavaSystem.Arraycopy(packets, 0, rv, 0, rv.Length);
		return rv;
	}
}
