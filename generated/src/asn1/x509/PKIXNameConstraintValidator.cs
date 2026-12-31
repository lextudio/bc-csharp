namespace Org.BouncyCastle.Asn1.X509;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1PrintableString = Org.BouncyCastle.Asn1.Asn1PrintableString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1ia5String = Org.BouncyCastle.Asn1.Asn1ia5String;
using Asn1utf8String = Org.BouncyCastle.Asn1.Asn1utf8String;
using AttributeTypeAndValue = Org.BouncyCastle.Asn1.X500.AttributeTypeAndValue;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using Hex = Org.BouncyCastle.Utilities.Encoders.Hex;
using IAsn1String = Org.BouncyCastle.Asn1.IAsn1String;
using IetfUtilities = Org.BouncyCastle.Asn1.X500.Style.IetfUtilities;
using Integers = Org.BouncyCastle.Utilities.Integers;
using Properties = Org.BouncyCastle.Utilities.Properties;
using Rdn = Org.BouncyCastle.Asn1.X500.Rdn;
using Rfc4519Style = Org.BouncyCastle.Asn1.X500.Style.Rfc4519Style;
using X500Name = Org.BouncyCastle.Asn1.X500.X500Name;

public partial class NameConstraintChecker : INameConstraintValidator {
	private Set<object> excludedSubtreesDN = new HashSet<object>();

	private Set<object> excludedSubtreesDNS = new HashSet<object>();

	/// <summary>
	/// id-on-SmtpUTF8Mailbox (RFC 8398 sec. 3), an internationalized email address carried as an otherName.
	/// </summary>
	private static readonly DerObjectIdentifier id_on_SmtpUTF8Mailbox = new DerObjectIdentifier("1.3.6.1.5.5.7.8.9");

	private Set<object> excludedSubtreesEmail = new HashSet<object>();

	private Set<object> excludedSubtreesURI = new HashSet<object>();

	private Set<object> excludedSubtreesIP = new HashSet<object>();

	private Set<object> excludedSubtreesOtherName = new HashSet<object>();

	private Set<object> permittedSubtreesDN;

	private Set<object> permittedSubtreesDNS;

	private Set<object> permittedSubtreesEmail;

	private Set<object> permittedSubtreesURI;

	private Set<object> permittedSubtreesIP;

	private const int DEFAULT_MAX_IP_RANGES = 4096;

	private Set<object> permittedSubtreesOtherName;

	public NameConstraintChecker() {
	}

	/// <summary>Checks if the given GeneralName is in the permitted set.</summary>
	/// <param name="name">The GeneralName</param>
	/// <exception cref="NameConstraintValidatorException">If the <c>name</c></exception>
	public virtual void CheckPermitted(GeneralName name) {
		Asn1Encodable nameValue = name.Name;
		switch (name.TagNo) {
		case GeneralName.OtherName:
			{
				OtherName otherName = OtherName.GetInstance(nameValue);
				CheckPermittedOtherName(permittedSubtreesOtherName, otherName);
				if (permittedSubtreesEmail != null && id_on_SmtpUTF8Mailbox.Equals(otherName.TypeID)) {
					CheckPermittedEmail(permittedSubtreesEmail, SmtpUTF8MailboxForEmailConstraints(otherName));
				}
				break;
			}
		case GeneralName.Rfc822Name:
			CheckPermittedEmail(ExtractNameAsString(nameValue));
			break;
		case GeneralName.DnsName:
			CheckPermittedDNS(permittedSubtreesDNS, ExtractNameAsString(nameValue));
			break;
		case GeneralName.DirectoryName:
			CheckPermittedDN(X500Name.GetInstance(nameValue));
			break;
		case GeneralName.UniformResourceIdentifier:
			CheckPermittedURI(permittedSubtreesURI, ExtractNameAsString(nameValue));
			break;
		case GeneralName.IPAddress:
			CheckPermittedIP(permittedSubtreesIP, Asn1OctetString.GetInstance(nameValue).GetOctets());
			break;
		default:
			break;
			// other tags to be ignored.
		}
	}

	/// <summary>Check if the given GeneralName is contained in the excluded set.</summary>
	/// <param name="name">The GeneralName.</param>
	/// <exception cref="NameConstraintValidatorException">
	/// If the <c>name</c> is
	/// excluded.
	/// </exception>
	public virtual void CheckExcluded(GeneralName name) {
		Asn1Encodable nameValue = name.Name;
		switch (name.TagNo) {
		case GeneralName.OtherName:
			{
				OtherName otherName = OtherName.GetInstance(nameValue);
				CheckExcludedOtherName(excludedSubtreesOtherName, otherName);
				if (!excludedSubtreesEmail.IsEmpty() && id_on_SmtpUTF8Mailbox.Equals(otherName.TypeID)) {
					CheckExcludedEmail(excludedSubtreesEmail, SmtpUTF8MailboxForEmailConstraints(otherName));
				}
				break;
			}
		case GeneralName.Rfc822Name:
			CheckExcludedEmail(ExtractNameAsString(nameValue));
			break;
		case GeneralName.DnsName:
			CheckExcludedDNS(excludedSubtreesDNS, ExtractNameAsString(nameValue));
			break;
		case GeneralName.DirectoryName:
			CheckExcludedDN(X500Name.GetInstance(nameValue));
			break;
		case GeneralName.UniformResourceIdentifier:
			CheckExcludedURI(excludedSubtreesURI, ExtractNameAsString(nameValue));
			break;
		case GeneralName.IPAddress:
			CheckExcludedIP(excludedSubtreesIP, Asn1OctetString.GetInstance(nameValue).GetOctets());
			break;
		default:
			break;
			// other tags to be ignored.
		}
	}

	public virtual void IntersectPermittedSubtree(GeneralSubtree permitted) {
		IntersectPermittedSubtree(new GeneralSubtree[] { permitted });
	}

	/// <summary>
	/// Updates the permitted set of these name constraints with the intersection
	/// with the given subtree.
	/// </summary>
	/// <param name="permitted">The permitted subtrees</param>
	public virtual void IntersectPermittedSubtree(GeneralSubtree[] permitted) {
		Map<object, object> subtreesMap = new HashMap<object, object>();
		// group in sets in a map ordered by tag no.
		for (int i = 0; i != permitted.Length; i++) {
			GeneralSubtree subtree = permitted[i];
			int? tagNo = Integers.ValueOf(subtree.Base.TagNo);
			Set<object> subtrees = (Set<object>)(object)subtreesMap.Get(tagNo);
			if (subtrees == null) {
				subtrees = new HashSet<object>();
				subtreesMap.Put(tagNo, subtrees);
			}
			subtrees.Add(subtree);
		}
		for (Iterator<object> it = subtreesMap.EntrySet().Iterator(); it.HasNext(); ) {
			Map.Entry<object, object> entry = (Map.Entry<object, object>)(object)it.Next();
			// go through all subtree groups
			int nameType = ((int?)entry.GetKey()).IntValue();
			Set<object> subtrees = (Set<object>)(object)entry.GetValue();
			switch (nameType) {
			case GeneralName.OtherName:
				permittedSubtreesOtherName = IntersectOtherName(permittedSubtreesOtherName, subtrees);
				break;
			case GeneralName.Rfc822Name:
				permittedSubtreesEmail = IntersectEmail(permittedSubtreesEmail, subtrees);
				break;
			case GeneralName.DnsName:
				permittedSubtreesDNS = IntersectDNS(permittedSubtreesDNS, subtrees);
				break;
			case GeneralName.DirectoryName:
				permittedSubtreesDN = IntersectDN(permittedSubtreesDN, subtrees);
				break;
			case GeneralName.UniformResourceIdentifier:
				permittedSubtreesURI = IntersectURI(permittedSubtreesURI, subtrees);
				break;
			case GeneralName.IPAddress:
				permittedSubtreesIP = IntersectIP(permittedSubtreesIP, subtrees);
				break;
			default:
				throw new System.InvalidOperationException("Unknown tag encountered: " + nameType);
			}
		}
	}

	public virtual void IntersectEmptyPermittedSubtree(int nameType) {
		switch (nameType) {
		case GeneralName.OtherName:
			permittedSubtreesOtherName = new HashSet<object>();
			break;
		case GeneralName.Rfc822Name:
			permittedSubtreesEmail = new HashSet<object>();
			break;
		case GeneralName.DnsName:
			permittedSubtreesDNS = new HashSet<object>();
			break;
		case GeneralName.DirectoryName:
			permittedSubtreesDN = new HashSet<object>();
			break;
		case GeneralName.UniformResourceIdentifier:
			permittedSubtreesURI = new HashSet<object>();
			break;
		case GeneralName.IPAddress:
			permittedSubtreesIP = new HashSet<object>();
			break;
		default:
			throw new System.InvalidOperationException("Unknown tag encountered: " + nameType);
		}
	}

	/// <summary>Adds a subtree to the excluded set of these name constraints.</summary>
	/// <param name="subtree">A subtree with an excluded GeneralName.</param>
	public virtual void AddExcludedSubtree(GeneralSubtree subtree) {
		GeneralName subtreeBase = subtree.Base;
		Asn1Encodable nameValue = subtreeBase.Name;
		switch (subtreeBase.TagNo) {
		case GeneralName.OtherName:
			excludedSubtreesOtherName = UnionOtherName(excludedSubtreesOtherName, OtherName.GetInstance(nameValue));
			break;
		case GeneralName.Rfc822Name:
			excludedSubtreesEmail = UnionEmail(excludedSubtreesEmail, ExtractNameAsString(nameValue));
			break;
		case GeneralName.DnsName:
			excludedSubtreesDNS = UnionDNS(excludedSubtreesDNS, ExtractNameAsString(nameValue));
			break;
		case GeneralName.DirectoryName:
			excludedSubtreesDN = UnionDN(excludedSubtreesDN, Asn1Sequence.GetInstance(nameValue));
			break;
		case GeneralName.UniformResourceIdentifier:
			excludedSubtreesURI = UnionURI(excludedSubtreesURI, ExtractNameAsString(nameValue));
			break;
		case GeneralName.IPAddress:
			excludedSubtreesIP = UnionIP(excludedSubtreesIP, Asn1OctetString.GetInstance(nameValue).GetOctets());
			break;
		default:
			throw new System.InvalidOperationException("Unknown tag encountered: " + subtreeBase.TagNo);
		}
	}

	public override int GetHashCode() {
		return HashCollection(excludedSubtreesDN) + HashCollection(excludedSubtreesDNS) + HashCollection(excludedSubtreesEmail) + HashCollection(excludedSubtreesIP) + HashCollection(excludedSubtreesURI) + HashCollection(excludedSubtreesOtherName) + HashCollection(permittedSubtreesDN) + HashCollection(permittedSubtreesDNS) + HashCollection(permittedSubtreesEmail) + HashCollection(permittedSubtreesIP) + HashCollection(permittedSubtreesURI) + HashCollection(permittedSubtreesOtherName);
	}

	public override bool Equals(object o) {
		if (!(o is NameConstraintChecker)) {
			return false;
		}
		NameConstraintChecker constraintValidator = (NameConstraintChecker)o;
		return CollectionsAreEqual(constraintValidator.excludedSubtreesDN, excludedSubtreesDN) && CollectionsAreEqual(constraintValidator.excludedSubtreesDNS, excludedSubtreesDNS) && CollectionsAreEqual(constraintValidator.excludedSubtreesEmail, excludedSubtreesEmail) && CollectionsAreEqual(constraintValidator.excludedSubtreesIP, excludedSubtreesIP) && CollectionsAreEqual(constraintValidator.excludedSubtreesURI, excludedSubtreesURI) && CollectionsAreEqual(constraintValidator.excludedSubtreesOtherName, excludedSubtreesOtherName) && CollectionsAreEqual(constraintValidator.permittedSubtreesDN, permittedSubtreesDN) && CollectionsAreEqual(constraintValidator.permittedSubtreesDNS, permittedSubtreesDNS) && CollectionsAreEqual(constraintValidator.permittedSubtreesEmail, permittedSubtreesEmail) && CollectionsAreEqual(constraintValidator.permittedSubtreesIP, permittedSubtreesIP) && CollectionsAreEqual(constraintValidator.permittedSubtreesURI, permittedSubtreesURI) && CollectionsAreEqual(constraintValidator.permittedSubtreesOtherName, permittedSubtreesOtherName);
	}

	public virtual void CheckPermittedDN(X500Name dns) {
		CheckPermittedDN(permittedSubtreesDN, Asn1Sequence.GetInstance(dns));
	}

	public virtual void CheckExcludedDN(X500Name dns) {
		CheckExcludedDN(excludedSubtreesDN, Asn1Sequence.GetInstance(dns));
	}

	public virtual void CheckPermittedEmail(string email) {
		CheckPermittedEmail(permittedSubtreesEmail, email);
	}

	public virtual void CheckExcludedEmail(string email) {
		CheckExcludedEmail(excludedSubtreesEmail, email);
	}

	private static bool WithinDNSubtree(Asn1Sequence dns, Asn1Sequence subtree) {
		// An empty subtree would be a prefix of every DN; treat it as "no match" instead, so an empty permitted
		// base can't nullify the permittedSubtrees restriction.
		if (subtree.Count < 1) {
			return false;
		}
		// A prefix can't be longer than the DN.
		if (subtree.Count > dns.Count) {
			return false;
		}
		// Relaxed anywhere-match needed for GSMA SGP.22, gated behind a property.
		if (Properties.IsOverrideSet(Properties.X509Sgp22NameConstraints)) {
			return WithinDNSubtreeSGP22(dns, subtree);
		}
		// RFC 5280 4.2.1.10 / 7.1: a directoryName constraint is satisfied only when the constraint's RDNSequence
		// is an initial prefix of the subject's. Match from index 0 only - searching for the constraint's first RDN
		// at an arbitrary offset let an attacker prepend RDNs ahead of the permitted sequence (e.g. a subject
		// C=FR,O=Attacker,C=US,O=TrustedOrg,CN=x being judged inside permitted subtree C=US,O=TrustedOrg) and still
		// pass the permittedSubtrees check.
		for (int j = 0; j < subtree.Count; j++) {
			// both subtree and dns are a ASN.1 Name and the elements are a RDN
			Rdn subtreeRdn = Rdn.GetInstance(subtree.GetObjectAt(j));
			Rdn dnsRdn = Rdn.GetInstance(dns.GetObjectAt(j));
			// Obey RFC 5280 7.1. Two relative distinguished names RDN1 and RDN2 match if they have the same number
			// of naming attributes and for each naming attribute in RDN1 there is a matching naming attribute in
			// RDN2. NOTE: this is now different from the RFC 3280 version, where only binary comparison was used.
			if (!IetfUtilities.RdnAreEqual(subtreeRdn, dnsRdn)) {
				return false;
			}
		}
		return true;
	}

	/// <summary>
	/// Relaxed directoryName subtree matching for GSMA SGP.22 v2.5 (sections 4.5.2.1.0.2 and
	/// 4.5.2.1.0.3), enabled only when <see cref="Properties.X509Sgp22NameConstraints"/> is set. Each
	/// RDN of the permitted subtree must be matched by some RDN of the subject DN regardless of
	/// position; additional subject attributes are permitted, and a serialNumber RDN is matched with
	/// a startsWith comparison wherever it occurs. This deliberately departs from the contiguous
	/// prefix matching of RFC 5280 7.1 implemented by <c>withinDNSubtree(ASN1Sequence, ASN1Sequence)</c>.
	/// </summary>
	private static bool WithinDNSubtreeSGP22(Asn1Sequence dns, Asn1Sequence subtree) {
		int count = dns.Count;
		Rdn[] dnsRdns = new Rdn[count];
		for (int i = 0; i < count; ++i) {
			dnsRdns[i] = Rdn.GetInstance(dns.GetObjectAt(i));
		}
		for (int i = 0; i < subtree.Count; i++) {
			Rdn subtreeRdn = Rdn.GetInstance(subtree.GetObjectAt(i));
			if (!RdnMatchesSGP22Any(subtreeRdn, dnsRdns)) {
				return false;
			}
		}
		return true;
	}

	private static bool RdnMatchesSGP22Any(Rdn subtreeRdn, Rdn[] dnsRdns) {
		for (int i = 0; i < dnsRdns.Length; ++i) {
			if (RdnMatchesSGP22(subtreeRdn, dnsRdns[i])) {
				return true;
			}
		}
		return false;
	}

	private static bool RdnMatchesSGP22(Rdn subtreeRdn, Rdn dnsRdn) {
		if (subtreeRdn.Count != dnsRdn.Count) {
			return false;
		}
		AttributeTypeAndValue subtreeFirst = subtreeRdn.First;
		AttributeTypeAndValue dnsFirst = dnsRdn.First;
		if (!subtreeFirst.Type.Equals(dnsFirst.Type)) {
			return false;
		}
		// Special treatment of serialNumber for the GSMA SGP.22 RSP specification: the constraint's
		// IIN is a prefix (EID digits 1 to 8) of the subject's EID. The subject side is held to the
		// encoding SGP.22 explicitly mandates (the EID "as a decimal PrintableString"); the constraint
		// side accepts any ASN.1 string form - X.520 binds serialNumber to PrintableString there too,
		// but only by inheritance, and refusing a misencoded trust-side IIN would reject every leaf
		// under that EUM (the historical code read it type-agnostically via toString). Anything else
		// falls through to ordinary RDN equality below instead of throwing from an ASN.1 accessor.
		if (subtreeRdn.Count == 1 && subtreeFirst.Type.Equals(Rfc4519Style.serialNumber)) {
			Asn1Encodable dnsFirstValue = dnsFirst.Value;
			Asn1Encodable subtreeFirstValue = subtreeFirst.Value;
			if (dnsFirstValue is Asn1PrintableString && subtreeFirstValue is IAsn1String) {
				return ((Asn1PrintableString)dnsFirstValue).String.StartsWithOrdinal(((IAsn1String)subtreeFirstValue).String);
			}
		}
		return IetfUtilities.RdnAreEqual(subtreeRdn, dnsRdn);
	}

	private static void CheckPermittedDN(Set<object> permitted, Asn1Sequence dns) {
		if (permitted != null && !(permitted.IsEmpty() && dns.Count == 0) && !IsDNConstrained(permitted, dns)) {
			throw new NameConstraintValidatorException("Subject distinguished name is not from a permitted subtree");
		}
	}

	private static void CheckExcludedDN(Set<object> excluded, Asn1Sequence dns) {
		if (IsDNConstrained(excluded, dns)) {
			throw new NameConstraintValidatorException("Subject distinguished name is from an excluded subtree");
		}
	}

	private static bool IsDNConstrained(Set<object> constraints, Asn1Sequence dns) {
		Iterator<object> it = constraints.Iterator();
		while (it.HasNext()) {
			Asn1Sequence subtree = (Asn1Sequence)it.Next();
			if (WithinDNSubtree(dns, subtree)) {
				return true;
			}
		}
		return false;
	}

	private static Set<object> IntersectDN(Set<object> permitted, Set<object> dns) {
		Set<object> intersect = new HashSet<object>();
		for (Iterator<object> it = dns.Iterator(); it.HasNext(); ) {
			GeneralSubtree subtree = (GeneralSubtree)it.Next();
			Asn1Sequence dn1 = Asn1Sequence.GetInstance(subtree.Base.Name);
			if (permitted == null) {
				if (dn1 != null) {
					intersect.Add(dn1);
				}
			}
			else {
				Iterator<object> _iter = permitted.Iterator();
				while (_iter.HasNext()) {
					Asn1Sequence dn2 = (Asn1Sequence)_iter.Next();
					if (WithinDNSubtree(dn1, dn2)) {
						intersect.Add(dn1);
					}
					else if (WithinDNSubtree(dn2, dn1)) {
						intersect.Add(dn2);
					}
				}
			}
		}
		return intersect;
	}

	private static Set<object> UnionDN(Set<object> excluded, Asn1Sequence dn) {
		if (excluded.IsEmpty()) {
			if (dn != null) {
				excluded.Add(dn);
			}
			return excluded;
		}
		else {
			Set<object> intersect = new HashSet<object>();
			Iterator<object> it = excluded.Iterator();
			while (it.HasNext()) {
				Asn1Sequence subtree = Asn1Sequence.GetInstance(it.Next());
				if (WithinDNSubtree(dn, subtree)) {
					intersect.Add(subtree);
				}
				else if (WithinDNSubtree(subtree, dn)) {
					intersect.Add(dn);
				}
				else {
					intersect.Add(subtree);
					intersect.Add(dn);
				}
			}
			return intersect;
		}
	}

	private static Set<object> IntersectOtherName(Set<object> permitted, Set<object> otherNames) {
		Set<object> intersect = new HashSet<object>();
		for (Iterator<object> it = otherNames.Iterator(); it.HasNext(); ) {
			GeneralSubtree subtree = (GeneralSubtree)it.Next();
			OtherName otherName1 = OtherName.GetInstance(subtree.Base.Name);
			if (otherName1 == null) {
				continue;
			}
			if (permitted == null) {
				intersect.Add(otherName1);
			}
			else {
				Iterator<object> it2 = permitted.Iterator();
				while (it2.HasNext()) {
					OtherName otherName2 = OtherName.GetInstance(it2.Next());
					IntersectOtherName(otherName1, otherName2, intersect);
				}
			}
		}
		return intersect;
	}

	private static void IntersectOtherName(OtherName otName1, OtherName otName2, Set<object> intersect) {
		if (otName1.Equals(otName2)) {
			intersect.Add(otName1);
		}
	}

	private static Set<object> UnionOtherName(Set<object> permitted, OtherName otherName) {
		Set<object> union = permitted != null ? new HashSet<object>(permitted) : new HashSet<object>();
		union.Add(otherName);
		return union;
	}

	private static Set<object> IntersectEmail(Set<object> permitted, Set<object> emails) {
		Set<object> intersect = new HashSet<object>();
		for (Iterator<object> it = emails.Iterator(); it.HasNext(); ) {
			string email = ExtractNameAsString((GeneralSubtree)it.Next());
			if (permitted == null) {
				intersect.Add(email);
			}
			else {
				Iterator<object> it2 = permitted.Iterator();
				while (it2.HasNext()) {
					string _permitted = (string)it2.Next();
					IntersectEmail(email, _permitted, intersect);
				}
			}
		}
		return intersect;
	}

	private static Set<object> UnionEmail(Set<object> excluded, string email) {
		if (excluded.IsEmpty()) {
			excluded.Add(email);
			return excluded;
		}
		Set<object> union = new HashSet<object>();
		Iterator<object> it = excluded.Iterator();
		while (it.HasNext()) {
			string _excluded = (string)it.Next();
			UnionEmail(_excluded, email, union);
		}
		return union;
	}

	/// <summary>
	/// Returns the intersection of the permitted IP ranges in <c>permitted</c> with
	/// <c>ips</c>.
	/// </summary>
	/// <param name="permitted">
	/// A <c>Set</c> of permitted IP addresses with their subnet mask as byte
	/// arrays.
	/// </param>
	/// <param name="ips">The IP address with its subnet mask.</param>
	/// <returns>The <c>Set</c> of permitted IP ranges intersected with <c>ips</c>.</returns>
	private static Set<object> IntersectIP(Set<object> permitted, Set<object> ips) {
		// keyed by value: a HashSet of byte[] compares identity, so equal ranges never collapsed and the set grew by
		// each certificate's subtree count; the cap covers non-contiguous masks, whose intersections can all differ
		int maxRanges = MaxPermittedIPRanges();
		Map<object, object> intersect = new HashMap<object, object>();
		for (Iterator<object> it = ips.Iterator(); it.HasNext(); ) {
			GeneralSubtree subtree = (GeneralSubtree)it.Next();
			byte[] ip = Asn1OctetString.GetInstance(subtree.Base.Name).GetOctets();
			if (permitted == null) {
				AddIPRange(intersect, ip, maxRanges);
			}
			else {
				Iterator<object> it2 = permitted.Iterator();
				while (it2.HasNext()) {
					byte[] _permitted = (byte[])it2.Next();
					byte[] intersection = IntersectIPRange(_permitted, ip);
					if (intersection != null) {
						AddIPRange(intersect, intersection, maxRanges);
					}
				}
			}
		}
		return new HashSet<object>(intersect.Values());
	}

	private static void AddIPRange(Map<object, object> ranges, byte[] range, int maxRanges) {
		ranges.Put(global::Org.BouncyCastle.Utilities.Strings.FromByteArray(range), range);
		if (ranges.Size() > maxRanges) {
			throw new System.InvalidOperationException("permitted iPAddress name constraints exceed " + maxRanges + " ranges");
		}
	}

	private static int MaxPermittedIPRanges() {
		try {
			int max = Properties.AsInteger(Properties.X509MaxNameConstraintIpRanges, DEFAULT_MAX_IP_RANGES);
			return max > 0 ? max : DEFAULT_MAX_IP_RANGES;
		}
		catch (NumberFormatException e) {
			return DEFAULT_MAX_IP_RANGES;
		}
	}

	/// <summary>
	/// Returns the union of the excluded IP ranges in <c>excluded</c>
	/// with <c>ip</c>.
	/// </summary>
	/// <param name="excluded">
	/// A <c>Set</c> of excluded IP addresses with their
	///                 subnet mask as byte arrays.
	/// </param>
	/// <param name="ip">The IP address with its subnet mask.</param>
	/// <returns>
	/// The <c>Set</c> of excluded IP ranges unified with
	/// <c>ip</c> as byte arrays.
	/// </returns>
	private static Set<object> UnionIP(Set<object> excluded, byte[] ip) {
		if (excluded.IsEmpty()) {
			if (ip != null) {
				excluded.Add(ip);
			}
			return excluded;
		}
		else {
			// keyed by value, as in intersectIP, so equal ranges collapse
			Map<object, object> union = new HashMap<object, object>();
			Iterator<object> it = excluded.Iterator();
			while (it.HasNext()) {
				byte[] _excluded = (byte[])it.Next();
				for (Iterator<object> rIt = UnionIPRange(_excluded, ip).Iterator(); rIt.HasNext(); ) {
					byte[] range = (byte[])rIt.Next();
					union.Put(global::Org.BouncyCastle.Utilities.Strings.FromByteArray(range), range);
				}
			}
			return new HashSet<object>(union.Values());
		}
	}

	/// <summary>Calculates the union if two IP ranges.</summary>
	/// <param name="ipWithSubmask1">The first IP address with its subnet mask.</param>
	/// <param name="ipWithSubmask2">The second IP address with its subnet mask.</param>
	/// <returns>A <c>Set</c> with the union of both addresses.</returns>
	private static Set<object> UnionIPRange(byte[] ipWithSubmask1, byte[] ipWithSubmask2) {
		Set<object> set = new HashSet<object>();
		// difficult, adding always all IPs is not wrong
		if (Arrays.AreEqual(ipWithSubmask1, ipWithSubmask2)) {
			set.Add(ipWithSubmask1);
		}
		else {
			set.Add(ipWithSubmask1);
			set.Add(ipWithSubmask2);
		}
		return set;
	}

	/// <summary>Calculates the intersection if two IP ranges.</summary>
	/// <param name="ipWithSubmask1">The first IP address with its subnet mask.</param>
	/// <param name="ipWithSubmask2">The second IP address with its subnet mask.</param>
	/// <returns>A single IP address with its subnet mask as a byte array, or null.</returns>
	private static byte[] IntersectIPRange(byte[] ipWithSubmask1, byte[] ipWithSubmask2) {
		// i.e. no intersection between IPv4 and IPv6 ranges
		if (ipWithSubmask1.Length != ipWithSubmask2.Length) {
			return null;
		}
		byte[][] temp = ExtractIPsAndSubnetMasks(ipWithSubmask1, ipWithSubmask2);
		byte[] ip1 = temp[0];
		byte[] subnetmask1 = temp[1];
		byte[] ip2 = temp[2];
		byte[] subnetmask2 = temp[3];
		byte[][] minMax = MinMaxIPs(ip1, subnetmask1, ip2, subnetmask2);
		byte[] min1 = minMax[0];
		byte[] max1 = minMax[1];
		byte[] min2 = minMax[2];
		byte[] max2 = minMax[3];
		byte[] max = Min(max1, max2);
		byte[] min = Max(min1, min2);
		// minimum IP address can't be bigger than max
		if (CompareTo(min, max) == 1) {
			return null;
		}
		// OR keeps all significant bits
		byte[] ip = Or(min1, min2);
		byte[] subnetmask = Or(subnetmask1, subnetmask2);
		return IpWithSubnetMask(ip, subnetmask);
	}

	/// <summary>Concatenates the IP address with its subnet mask.</summary>
	/// <param name="ip">The IP address.</param>
	/// <param name="subnetMask">Its subnet mask.</param>
	/// <returns>The concatenated IP address with its subnet mask.</returns>
	private static byte[] IpWithSubnetMask(byte[] ip, byte[] subnetMask) {
		return Arrays.Concatenate(ip, subnetMask);
	}

	/// <summary>Splits the IP addresses and their subnet mask.</summary>
	/// <param name="ipWithSubmask1">The first IP address with the subnet mask.</param>
	/// <param name="ipWithSubmask2">The second IP address with the subnet mask.</param>
	/// <returns>
	/// An array with two elements. Each element contains the IP address
	/// and the subnet mask in this order.
	/// </returns>
	private static byte[][] ExtractIPsAndSubnetMasks(byte[] ipWithSubmask1, byte[] ipWithSubmask2) {
		int ipLength = ipWithSubmask1.Length / 2;
		byte[] ip1 = new byte[ipLength];
		byte[] subnetmask1 = new byte[ipLength];
		JavaSystem.Arraycopy(ipWithSubmask1, 0, ip1, 0, ipLength);
		JavaSystem.Arraycopy(ipWithSubmask1, ipLength, subnetmask1, 0, ipLength);
		byte[] ip2 = new byte[ipLength];
		byte[] subnetmask2 = new byte[ipLength];
		JavaSystem.Arraycopy(ipWithSubmask2, 0, ip2, 0, ipLength);
		JavaSystem.Arraycopy(ipWithSubmask2, ipLength, subnetmask2, 0, ipLength);
		return new byte[][] { ip1, subnetmask1, ip2, subnetmask2 };
	}

	/// <summary>
	/// Based on the two IP addresses and their subnet masks the IP range is
	/// computed for each IP address - subnet mask pair and returned as the
	/// minimum IP address and the maximum address of the range.
	/// </summary>
	/// <param name="ip1">The first IP address.</param>
	/// <param name="subnetmask1">The subnet mask of the first IP address.</param>
	/// <param name="ip2">The second IP address.</param>
	/// <param name="subnetmask2">The subnet mask of the second IP address.</param>
	/// <returns>
	/// A array with two elements. The first/second element contains the
	/// min and max IP address of the first/second IP address and its
	/// subnet mask.
	/// </returns>
	private static byte[][] MinMaxIPs(byte[] ip1, byte[] subnetmask1, byte[] ip2, byte[] subnetmask2) {
		int ipLength = ip1.Length;
		byte[] min1 = new byte[ipLength];
		byte[] max1 = new byte[ipLength];
		byte[] min2 = new byte[ipLength];
		byte[] max2 = new byte[ipLength];
		for (int i = 0; i < ipLength; i++) {
			min1[i] = (byte)((sbyte)ip1[i] & (sbyte)subnetmask1[i]);
			max1[i] = (byte)((sbyte)ip1[i] & (sbyte)subnetmask1[i] | ~(sbyte)subnetmask1[i]);
			min2[i] = (byte)((sbyte)ip2[i] & (sbyte)subnetmask2[i]);
			max2[i] = (byte)((sbyte)ip2[i] & (sbyte)subnetmask2[i] | ~(sbyte)subnetmask2[i]);
		}
		return new byte[][] { min1, max1, min2, max2 };
	}

	private static void CheckPermittedEmail(Set<object> permitted, string email) {
		if (permitted == null || (email.Length == 0 && permitted.Size() == 0)) {
			return;
		}
		CheckEmailNotAmbiguous(email);
		CheckEmailIsMailbox(email);
		CheckNoEmptyLabel(EmailHost(email), "Subject email address host");
		if (!IsEmailConstrained(permitted, email)) {
			throw new NameConstraintValidatorException("Subject email address is not from a permitted subtree.");
		}
	}

	private static void CheckExcludedEmail(Set<object> excluded, string email) {
		if (excluded.IsEmpty()) {
			return;
		}
		CheckEmailNotAmbiguous(email);
		CheckEmailIsMailbox(email);
		CheckNoEmptyLabel(EmailHost(email), "Subject email address host");
		if (IsEmailConstrained(excluded, email)) {
			throw new NameConstraintValidatorException("Email address is from an excluded subtree.");
		}
	}

	/// <summary>
	/// A tested rfc822Name must have exactly one '@': a quoted local part may legally contain '@'
	/// (RFC 5321 sec. 4.1.2), so a value with more than one is ambiguous and could be split into the
	/// wrong host, evading a constraint. Fail closed rather than guess. This applies to tested names
	/// only; a constraint is matched by whole-string equality, so its '@' positions are immaterial.
	/// Skipped when <see cref="Properties.X509AllowLenientRfc822Name"/> opts back in to legacy parsing.
	/// </summary>
	private static void CheckEmailNotAmbiguous(string email) {
		if (email.IndexOfOrdinal('@') != email.LastIndexOfOrdinal('@') && !Properties.IsOverrideSet(Properties.X509AllowLenientRfc822Name)) {
			throw new NameConstraintValidatorException("Subject email address is ambiguous (multiple '@').");
		}
	}

	/// <summary>
	/// A tested rfc822Name must be a Mailbox, "Local-part@Domain", without a phrase before it, a comment
	/// after it or angle brackets around it (RFC 5280 sec. 4.2.1.6). In "Alice &lt;alice@example.com&gt;"
	/// the text past the '@' is not the host, so comparing it would let the name evade a constraint on
	/// example.com. Fail closed: the host may hold only host name characters, or be a bracketed address
	/// literal, and an unquoted local part none of the characters the other forms need.
	/// Skipped when <see cref="Properties.X509AllowLenientRfc822Name"/> opts back in to legacy parsing.
	/// </summary>
	private static void CheckEmailIsMailbox(string email) {
		if (Properties.IsOverrideSet(Properties.X509AllowLenientRfc822Name)) {
			return;
		}
		int atPos = email.IndexOfOrdinal('@');
		bool isQuoted = atPos > 1 && email[0] == '"' && email[atPos - 1] == '"';
		bool isMailbox = true;
		for (int i = 0; !isQuoted && i < atPos; i++) {
			char c = email[i];
			isMailbox &= c > ' ' && c != 0x7f && "<>(),;\"\\".IndexOfOrdinal(c) < 0;
		}
		string host = email.Substring(atPos + 1);
		if (host.StartsWithOrdinal("[") && host.EndsWithOrdinal("]")) {
			isMailbox &= HasOnlyHostChars(host.SubstringTo(1, host.Length - 1), true);
		}
		else {
			isMailbox &= HasOnlyHostChars(host, false);
		}
		if (!isMailbox) {
			throw new NameConstraintValidatorException("Subject email address is not of the form local-part@domain.");
		}
	}

	/// <summary>
	/// Return true if every character of host is an ASCII letter or digit, '-', '.' or '_' (not a host name
	/// character, but in use and harmless to a label by label compare), or a ':' in an address literal.
	/// </summary>
	private static bool HasOnlyHostChars(string host, bool isAddressLiteral) {
		for (int i = 0; i < host.Length; i++) {
			char c = host[i];
			if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_' || (isAddressLiteral && c == ':'))) {
				return false;
			}
		}
		return true;
	}

	/// <summary>
	/// The host of a tested rfc822Name, which is everything past the '@' - or the whole value when
	/// there is none, the form a bare domain takes. Only meaningful once
	/// <c>checkEmailNotAmbiguous</c> has established there is at most one '@', so that the local
	/// part cannot be mistaken for the host; the local part is deliberately left out, since a quoted
	/// one may legally carry the doubled dot <c>checkNoEmptyLabel</c> refuses in a host.
	/// </summary>
	private static string EmailHost(string email) {
		return email.Substring(email.IndexOfOrdinal('@') + 1);
	}

	/// <summary>
	/// The mailbox of an SmtpUTF8Mailbox, for checking against rfc822Name constraints, which RFC 8398
	/// sec. 6 extends to cover it. The comparison is on the domain, so a mailbox with a non-ASCII domain
	/// would need IDNA2008 conversion, which this class does not do: such a mailbox, or one that is not a
	/// UTF8String of the form local-part@domain, is refused rather than let past the constraints.
	/// </summary>
	private static string SmtpUTF8MailboxForEmailConstraints(OtherName otherName) {
		if (!(otherName.Value.ToAsn1Object() is Asn1utf8String)) {
			throw new NameConstraintValidatorException("Subject SmtpUTF8Mailbox is not a UTF8String.");
		}
		string mailbox = ((Asn1utf8String)otherName.Value.ToAsn1Object()).String;
		int atPos = mailbox.IndexOfOrdinal('@');
		if (atPos <= 0 || atPos == mailbox.Length - 1) {
			throw new NameConstraintValidatorException("Subject SmtpUTF8Mailbox is not of the form local-part@domain.");
		}
		for (int i = atPos + 1; i < mailbox.Length; i++) {
			if (mailbox[i] >= 0x80) {
				throw new NameConstraintValidatorException("Subject SmtpUTF8Mailbox domain is not ASCII and cannot be checked against email name constraints.");
			}
		}
		return mailbox;
	}

	private static void CheckPermittedOtherName(Set<object> permitted, OtherName otherName) {
		if (permitted != null && !IsOtherNameConstrained(permitted, otherName)) {
			throw new NameConstraintValidatorException("Subject OtherName is not from a permitted subtree.");
		}
	}

	private static void CheckExcludedOtherName(Set<object> excluded, OtherName otherName) {
		if (IsOtherNameConstrained(excluded, otherName)) {
			throw new NameConstraintValidatorException("OtherName is from an excluded subtree.");
		}
	}

	/// <summary>
	/// Checks if the IP <c>ip</c> is included in the permitted set
	/// <c>permitted</c>.
	/// </summary>
	/// <param name="permitted">
	/// A <c>Set</c> of permitted IP addresses with
	///                  their subnet mask as byte arrays.
	/// </param>
	/// <param name="ip">The IP address.</param>
	/// <exception cref="NameConstraintValidatorException">if the IP is not permitted.</exception>
	private static void CheckPermittedIP(Set<object> permitted, byte[] ip) {
		if (permitted != null && !(ip.Length == 0 && permitted.Size() == 0) && !IsIPConstrained(permitted, ip)) {
			throw new NameConstraintValidatorException("IP is not from a permitted subtree.");
		}
	}

	/// <summary>
	/// Checks if the IP <c>ip</c> is included in the excluded set
	/// <c>excluded</c>.
	/// </summary>
	/// <param name="excluded">
	/// A <c>Set</c> of excluded IP addresses with their
	///                 subnet mask as byte arrays.
	/// </param>
	/// <param name="ip">The IP address.</param>
	/// <exception cref="NameConstraintValidatorException">if the IP is excluded.</exception>
	private static void CheckExcludedIP(Set<object> excluded, byte[] ip) {
		if (IsIPConstrained(excluded, ip)) {
			throw new NameConstraintValidatorException("IP is from an excluded subtree.");
		}
	}

	private static bool IsIPConstrained(Set<object> constraints, byte[] ip) {
		Iterator<object> it = constraints.Iterator();
		while (it.HasNext()) {
			byte[] constraint = (byte[])it.Next();
			if (IsIPConstrained(constraint, ip)) {
				return true;
			}
		}
		return false;
	}

	/// <summary>
	/// Checks if the IP address <c>ip</c> is constrained by
	/// <c>constraint</c>.
	/// </summary>
	/// <param name="ip">The IP address.</param>
	/// <param name="constraint">
	/// The constraint. This is an IP address concatenated with
	///                   its subnetmask.
	/// </param>
	/// <returns>
	/// <c>true</c> if constrained, <c>false</c>
	/// otherwise.
	/// </returns>
	private static bool IsIPConstrained(byte[] constraint, byte[] ip) {
		// Normalise IPv4-mapped IPv6 (::ffff:0:0/96 per RFC 4291 sec. 2.5.5.2)
		// to IPv4 on BOTH sides before the length-equality pre-filter, so a
		// SAN that encodes the same IPv4 address using the 16-byte IPv4-
		// mapped IPv6 form doesn't escape an 8-byte IPv4 constraint via
		// the address-family-length mismatch. RFC 4291 makes the two forms
		// equivalent for host identification, so the normalisation is also
		// semantics-preserving in the permitted-subtree direction.
		byte[] normIp = NormalizeIPv4MappedIPv6Address(ip);
		byte[] normConstraint = NormalizeIPv4MappedIPv6Constraint(constraint);
		int ipLength = normIp.Length;
		if (ipLength != (normConstraint.Length / 2)) {
			return false;
		}
		byte[] subnetMask = new byte[ipLength];
		JavaSystem.Arraycopy(normConstraint, ipLength, subnetMask, 0, ipLength);
		byte[] permittedSubnetAddress = new byte[ipLength];
		byte[] ipSubnetAddress = new byte[ipLength];
		// the resulting IP address by applying the subnet mask
		for (int i = 0; i < ipLength; i++) {
			permittedSubnetAddress[i] = (byte)((sbyte)normConstraint[i] & (sbyte)subnetMask[i]);
			ipSubnetAddress[i] = (byte)((sbyte)normIp[i] & (sbyte)subnetMask[i]);
		}
		return Arrays.AreEqual(permittedSubnetAddress, ipSubnetAddress);
	}

	/// <summary>
	/// If <c>ip</c> is a 16-byte IPv4-mapped IPv6 address (RFC 4291
	/// sec. 2.5.5.2: leading 80 bits zero, next 16 bits all-ones, trailing
	/// 32 bits the IPv4 address), return the 4-byte IPv4 form; otherwise
	/// return <c>ip</c> unchanged.
	/// </summary>
	private static byte[] NormalizeIPv4MappedIPv6Address(byte[] ip) {
		if (!IsIPv4MappedIPv6Address(ip)) {
			return ip;
		}
		byte[] ipv4 = new byte[4];
		JavaSystem.Arraycopy(ip, 12, ipv4, 0, 4);
		return ipv4;
	}

	/// <summary>
	/// A Name-Constraints iPAddress constraint is encoded as
	/// <c>IP || subnet-mask</c>. If both halves are in IPv4-mapped IPv6
	/// form (the IP half matches the <c>::ffff:0:0/96</c> prefix and the
	/// mask half is all-ones across the first 96 bits), reduce to the
	/// 8-byte (4-byte IPv4 || 4-byte mask) form. Otherwise return the
	/// constraint unchanged. The mask check matters: a mask narrower than
	/// /96 means the constraint is really an IPv6 range that happens to
	/// start at an IPv4-mapped address, and collapsing it to IPv4 would
	/// change which addresses match.
	/// </summary>
	private static byte[] NormalizeIPv4MappedIPv6Constraint(byte[] constraint) {
		if (constraint.Length != 32) {
			return constraint;
		}
		byte[] ipHalf = new byte[16];
		byte[] maskHalf = new byte[16];
		JavaSystem.Arraycopy(constraint, 0, ipHalf, 0, 16);
		JavaSystem.Arraycopy(constraint, 16, maskHalf, 0, 16);
		if (!IsIPv4MappedIPv6Address(ipHalf)) {
			return constraint;
		}
		for (int i = 0; i < 12; i++) {
			if (maskHalf[i] != unchecked((byte)(0xff))) {
				return constraint;
			}
		}
		byte[] result = new byte[8];
		JavaSystem.Arraycopy(ipHalf, 12, result, 0, 4);
		JavaSystem.Arraycopy(maskHalf, 12, result, 4, 4);
		return result;
	}

	private static bool IsIPv4MappedIPv6Address(byte[] ip) {
		if (ip == null || ip.Length != 16) {
			return false;
		}
		for (int i = 0; i < 10; i++) {
			if (ip[i] != 0) {
				return false;
			}
		}
		return ip[10] == unchecked((byte)(0xff)) && ip[11] == unchecked((byte)(0xff));
	}

	private static bool IsOtherNameConstrained(Set<object> constraints, OtherName otherName) {
		Iterator<object> it = constraints.Iterator();
		while (it.HasNext()) {
			OtherName constraint = OtherName.GetInstance(it.Next());
			if (IsOtherNameConstrained(constraint, otherName)) {
				return true;
			}
		}
		return false;
	}

	private static bool IsOtherNameConstrained(OtherName constraint, OtherName otherName) {
		return constraint.Equals(otherName);
	}

	private static bool IsEmailConstrained(Set<object> constraints, string email) {
		Iterator<object> it = constraints.Iterator();
		while (it.HasNext()) {
			string constraint = (string)it.Next();
			if (IsEmailConstrained(constraint, email)) {
				return true;
			}
		}
		return false;
	}

	private static bool IsEmailConstrained(string constraint, string email) {
		int atPos = constraint.IndexOfOrdinal('@');
		// a particular mailbox. RFC 1034 root-label trailing dot: the dNSName path strips it (see
		// isDNSConstrained); apply the same canonicalisation to the rfc822Name host so a trailing dot
		// (e.g. "user@bank.com.") cannot slip a leaf past an excluded/permitted "bank.com" constraint.
		if (atPos > 0) {
			return StripTrailingDot(email).EqualsIgnoreCase(StripTrailingDot(constraint));
		}
		string sub = StripTrailingDot(email.Substring(email.IndexOfOrdinal('@') + 1));
		// "@domain" style
		if (atPos == 0) {
			return sub.EqualsIgnoreCase(StripTrailingDot(constraint.Substring(1)));
		}
		// address in sub domain
		if (constraint.StartsWithOrdinal(".")) {
			return WithinDomain(sub, constraint);
		}
		// on particular host
		return sub.EqualsIgnoreCase(StripTrailingDot(constraint));
	}

	private static bool WithinDomain(string testDomain, string domain) {
		if (domain.StartsWithOrdinal(".")) {
			domain = domain.Substring(1);
		}
		// Strip the RFC 1034 root-label trailing dot so the per-label
		// compare doesn't see a phantom empty label.
		testDomain = StripTrailingDot(testDomain);
		domain = StripTrailingDot(domain);
		string[] domainParts = global::Org.BouncyCastle.Utilities.Strings.Split(domain, '.');
		string[] testDomainParts = global::Org.BouncyCastle.Utilities.Strings.Split(testDomain, '.');
		// must have at least one subdomain
		if (testDomainParts.Length <= domainParts.Length) {
			return false;
		}
		int d = testDomainParts.Length - domainParts.Length;
		if (testDomainParts[d - 1].Equals("")) {
			return false;
		}
		for (int i = 0; i < domainParts.Length; i++) {
			if (!domainParts[i].EqualsIgnoreCase(testDomainParts[d + i])) {
				return false;
			}
		}
		return true;
	}

	private static void CheckExcludedDNS(Set<object> excluded, string dns) {
		if (excluded.IsEmpty()) {
			return;
		}
		CheckNoEmptyLabel(dns, "DNS name");
		if (IsDNSConstrained(excluded, dns) || IsWildcardExcluded(excluded, dns)) {
			throw new NameConstraintValidatorException("DNS is from an excluded subtree.");
		}
	}

	/// <summary>
	/// A dNSName whose leftmost label carries a wildcard ("*.example.com", or the partial forms
	/// "b*.example.com", "*r.example.com", "b*r.example.com" that hostname matching also honours)
	/// stands for every host one label below its base, so it covers an excluded host at that level
	/// even though the two names have the same number of labels and so neither is within the
	/// other's domain. Such a name is excluded when an excluded host constraint - not a ".domain"
	/// subdomains-only constraint - sits exactly one label below the wildcard's base.
	/// </summary>
	private static bool IsWildcardExcluded(Set<object> excluded, string dns) {
		string name = StripTrailingDot(dns);
		int firstDot = name.IndexOfOrdinal('.');
		if (firstDot <= 0 || name.LastIndexOfOrdinal('*', firstDot - 1) < 0) {
			return false;
		}
		string @base = name.Substring(firstDot + 1);
		if (@base.Length == 0) {
			return false;
		}
		int baseLabels = global::Org.BouncyCastle.Utilities.Strings.Split(@base, '.').Length;
		Iterator<object> it = excluded.Iterator();
		while (it.HasNext()) {
			string constraint = (string)it.Next();
			if (constraint.StartsWithOrdinal(".")) {
				continue;
			}
			constraint = StripTrailingDot(constraint);
			string[] constraintLabels = global::Org.BouncyCastle.Utilities.Strings.Split(constraint, '.');
			if (constraintLabels.Length == baseLabels + 1 && constraintLabels[0].Length != 0 && WithinDomain(constraint, @base)) {
				return true;
			}
		}
		return false;
	}

	private static void CheckPermittedDNS(Set<object> permitted, string dns) {
		if (permitted == null || (dns.Length == 0 && permitted.Size() == 0)) {
			return;
		}
		CheckNoEmptyLabel(dns, "DNS name");
		if (!IsDNSConstrained(permitted, dns)) {
			throw new NameConstraintValidatorException("DNS is not from a permitted subtree.");
		}
	}

	private static bool IsDNSConstrained(Set<object> constraints, string dns) {
		Iterator<object> it = constraints.Iterator();
		while (it.HasNext()) {
			string constraint = (string)it.Next();
			if (IsDNSConstrained(constraint, dns)) {
				return true;
			}
		}
		return false;
	}

	private static bool IsDNSConstrained(string constraint, string dns) {
		// RFC 1034 sec. 3.1 allows a trailing dot to denote the root label of
		// a fully-qualified domain name. A dNSName SAN such as
		// "foo.example.com." (legal IA5String per RFC 5280 sec. 4.2.1.6) used
		// to escape Name-Constraint matching because withinDomain split it
		// to ["foo", "example", "com", ""], misaligning the per-label
		// compare against a "example.com" constraint and returning "not
		// constrained" — bypassing the excluded subtree.  Normalise away
		// at most one trailing dot on both sides before comparing.
		string normDns = StripTrailingDot(dns);
		string normConstraint = StripTrailingDot(constraint);
		return normDns.EqualsIgnoreCase(normConstraint) || WithinDomain(normDns, normConstraint);
	}

	private static string StripTrailingDot(string s) {
		// length > 1 so a single bare "." (theoretically the empty-label
		// root) is preserved rather than reduced to "".
		if (s != null && s.Length > 1 && s[s.Length - 1] == '.') {
			return s.SubstringTo(0, s.Length - 1);
		}
		return s;
	}

	/// <summary>
	/// A tested host must carry no empty label. RFC 1034 sec. 3.5 admits none but the root, so the
	/// single trailing dot of a fully-qualified name is legal - and <c>stripTrailingDot</c> removes
	/// it - while a leading dot, a doubled dot or a second trailing dot is not a name RFC 5280
	/// sec. 4.2.1.6 admits. Such a value is refused rather than canonicalised: deciding that
	/// "example.com.." names example.com would be this validator's guess, and a consumer resolving or
	/// comparing the name does not read it that way, so a name it cannot match is failed closed. This
	/// applies to tested names only - a constraint may legitimately begin with a dot, which is how
	/// this implementation spells "subdomains only".
	/// </summary>
	/// <param name="host">the host part of the tested name.</param>
	/// <param name="nameType">how to describe the name in the exception message.</param>
	/// <exception cref="NameConstraintValidatorException">if the host carries an empty label.</exception>
	private static void CheckNoEmptyLabel(string host, string nameType) {
		if (host.IndexOfOrdinal("..") >= 0 || (host.Length > 1 && host[0] == '.')) {
			throw new NameConstraintValidatorException(nameType + " has an empty label.");
		}
	}

	/// <summary>
	/// The host of a URI subject to a name constraint must be a fully qualified domain name (RFC 5280
	/// sec. 4.2.1.10). A wildcard label, as in "https://*.forbidden.example/", or a percent-encoded
	/// character, as in "https://forbidden%2Eexample/", which RFC 3986 sec. 6.2.2.2 makes the same host,
	/// would escape an excluded "forbidden.example" subtree in a literal compare. A host holding anything
	/// but host name characters is therefore refused rather than matched, for excluded and permitted
	/// subtrees alike, as is a URI with a backslash, which some consumers read as the end of the host.
	/// Bracketed IP literals are still compared.
	/// </summary>
	/// <param name="uri">the tested URI.</param>
	/// <exception cref="NameConstraintValidatorException">if the host has an empty label or is not a host name.</exception>
	private static void CheckURIHost(string uri) {
		string host = ExtractHostFromURL(uri);
		CheckNoEmptyLabel(host, "URI host");
		if (uri.IndexOfOrdinal('\\') >= 0 || !HasOnlyHostChars(host, ExtractHostPort(uri).StartsWithOrdinal("["))) {
			throw new NameConstraintValidatorException("URI host is not a fully qualified domain name.");
		}
	}

	/// <summary>
	/// The common part of <c>email1</c> and <c>email2</c> is
	/// added to the union <c>union</c>. If <c>email1</c> and
	/// <c>email2</c> have nothing in common they are added both.
	/// </summary>
	/// <param name="email1">Email address constraint 1.</param>
	/// <param name="email2">Email address constraint 2.</param>
	/// <param name="union">The union.</param>
	private static void UnionEmail(string email1, string email2, Set<object> union) {
		// email1 is a particular address
		if (email1.IndexOfOrdinal('@') != -1) {
			string _sub = email1.Substring(email1.IndexOfOrdinal('@') + 1);
			// both are a particular mailbox
			if (email2.IndexOfOrdinal('@') != -1) {
				if (email1.EqualsIgnoreCase(email2)) {
					union.Add(email1);
				}
				else {
					union.Add(email1);
					union.Add(email2);
				}
			}
			else if (email2.StartsWithOrdinal(".")) {
				if (WithinDomain(_sub, email2)) {
					union.Add(email2);
				}
				else {
					union.Add(email1);
					union.Add(email2);
				}
			}
			else {
				if (_sub.EqualsIgnoreCase(email2)) {
					union.Add(email2);
				}
				else {
					union.Add(email1);
					union.Add(email2);
				}
			}
		}
		else if (email1.StartsWithOrdinal(".")) {
			if (email2.IndexOfOrdinal('@') != -1) {
				string _sub = email2.Substring(email2.IndexOfOrdinal('@') + 1);
				if (WithinDomain(_sub, email1)) {
					union.Add(email1);
				}
				else {
					union.Add(email1);
					union.Add(email2);
				}
			}
			else if (email2.StartsWithOrdinal(".")) {
				if (IsDNSConstrained(email2, email1)) {
					union.Add(email2);
				}
				else if (WithinDomain(email2, email1)) {
					union.Add(email1);
				}
				else {
					union.Add(email1);
					union.Add(email2);
				}
			}
			else {
				if (WithinDomain(email2, email1)) {
					union.Add(email1);
				}
				else {
					union.Add(email1);
					union.Add(email2);
				}
			}
		}
		else {
			if (email2.IndexOfOrdinal('@') != -1) {
				string _sub = email2.Substring(email2.IndexOfOrdinal('@') + 1);
				if (_sub.EqualsIgnoreCase(email1)) {
					union.Add(email1);
				}
				else {
					union.Add(email1);
					union.Add(email2);
				}
			}
			else if (email2.StartsWithOrdinal(".")) {
				if (WithinDomain(email1, email2)) {
					union.Add(email2);
				}
				else {
					union.Add(email1);
					union.Add(email2);
				}
			}
			else {
				if (email1.EqualsIgnoreCase(email2)) {
					union.Add(email1);
				}
				else {
					union.Add(email1);
					union.Add(email2);
				}
			}
		}
	}

	private static void UnionURI(string email1, string email2, Set<object> union) {
		// email1 is a particular address
		if (email1.IndexOfOrdinal('@') != -1) {
			string _sub = email1.Substring(email1.IndexOfOrdinal('@') + 1);
			// both are a particular mailbox
			if (email2.IndexOfOrdinal('@') != -1) {
				if (email1.EqualsIgnoreCase(email2)) {
					union.Add(email1);
				}
				else {
					union.Add(email1);
					union.Add(email2);
				}
			}
			else if (email2.StartsWithOrdinal(".")) {
				if (WithinDomain(_sub, email2)) {
					union.Add(email2);
				}
				else {
					union.Add(email1);
					union.Add(email2);
				}
			}
			else {
				if (_sub.EqualsIgnoreCase(email2)) {
					union.Add(email2);
				}
				else {
					union.Add(email1);
					union.Add(email2);
				}
			}
		}
		else if (email1.StartsWithOrdinal(".")) {
			if (email2.IndexOfOrdinal('@') != -1) {
				string _sub = email2.Substring(email2.IndexOfOrdinal('@') + 1);
				if (WithinDomain(_sub, email1)) {
					union.Add(email1);
				}
				else {
					union.Add(email1);
					union.Add(email2);
				}
			}
			else if (email2.StartsWithOrdinal(".")) {
				if (IsDNSConstrained(email2, email1)) {
					union.Add(email2);
				}
				else if (WithinDomain(email2, email1)) {
					union.Add(email1);
				}
				else {
					union.Add(email1);
					union.Add(email2);
				}
			}
			else {
				if (WithinDomain(email2, email1)) {
					union.Add(email1);
				}
				else {
					union.Add(email1);
					union.Add(email2);
				}
			}
		}
		else {
			if (email2.IndexOfOrdinal('@') != -1) {
				string _sub = email2.Substring(email2.IndexOfOrdinal('@') + 1);
				if (_sub.EqualsIgnoreCase(email1)) {
					union.Add(email1);
				}
				else {
					union.Add(email1);
					union.Add(email2);
				}
			}
			else if (email2.StartsWithOrdinal(".")) {
				if (WithinDomain(email1, email2)) {
					union.Add(email2);
				}
				else {
					union.Add(email1);
					union.Add(email2);
				}
			}
			else {
				if (email1.EqualsIgnoreCase(email2)) {
					union.Add(email1);
				}
				else {
					union.Add(email1);
					union.Add(email2);
				}
			}
		}
	}

	private static Set<object> IntersectDNS(Set<object> permitted, Set<object> dnss) {
		Set<object> intersect = new HashSet<object>();
		for (Iterator<object> it = dnss.Iterator(); it.HasNext(); ) {
			string dns = ExtractNameAsString((GeneralSubtree)it.Next());
			if (permitted == null) {
				intersect.Add(dns);
			}
			else {
				Iterator<object> _iter = permitted.Iterator();
				while (_iter.HasNext()) {
					string _permitted = (string)_iter.Next();
					if (IsDNSConstrained(dns, _permitted)) {
						intersect.Add(_permitted);
					}
					else if (WithinDomain(dns, _permitted)) {
						intersect.Add(dns);
					}
					else {
						// No intersection
					}
				}
			}
		}
		return intersect;
	}

	private static Set<object> UnionDNS(Set<object> excluded, string dns) {
		if (excluded.IsEmpty()) {
			excluded.Add(dns);
			return excluded;
		}
		Set<object> union = new HashSet<object>();
		Iterator<object> _iter = excluded.Iterator();
		while (_iter.HasNext()) {
			string _permitted = (string)_iter.Next();
			if (IsDNSConstrained(dns, _permitted)) {
				union.Add(dns);
			}
			else if (WithinDomain(dns, _permitted)) {
				union.Add(_permitted);
			}
			else {
				union.Add(_permitted);
				union.Add(dns);
			}
		}
		return union;
	}

	/// <summary>
	/// The most restricting part from <c>email1</c> and
	/// <c>email2</c> is added to the intersection <c>intersect</c>.
	/// </summary>
	/// <param name="email1">Email address constraint 1.</param>
	/// <param name="email2">Email address constraint 2.</param>
	/// <param name="intersect">The intersection.</param>
	private static void IntersectEmail(string email1, string email2, Set<object> intersect) {
		// email1 is a particular address
		if (email1.IndexOfOrdinal('@') != -1) {
			string _sub = email1.Substring(email1.IndexOfOrdinal('@') + 1);
			// both are a particular mailbox
			if (email2.IndexOfOrdinal('@') != -1) {
				if (email1.EqualsIgnoreCase(email2)) {
					intersect.Add(email1);
				}
			}
			else if (email2.StartsWithOrdinal(".")) {
				if (WithinDomain(_sub, email2)) {
					intersect.Add(email1);
				}
			}
			else {
				if (_sub.EqualsIgnoreCase(email2)) {
					intersect.Add(email1);
				}
			}
		}
		else if (email1.StartsWithOrdinal(".")) {
			if (email2.IndexOfOrdinal('@') != -1) {
				string _sub = email2.Substring(email2.IndexOfOrdinal('@') + 1);
				if (WithinDomain(_sub, email1)) {
					intersect.Add(email2);
				}
			}
			else if (email2.StartsWithOrdinal(".")) {
				if (IsDNSConstrained(email2, email1)) {
					intersect.Add(email1);
				}
				else if (WithinDomain(email2, email1)) {
					intersect.Add(email2);
				}
				else {
					// No intersection
				}
			}
			else {
				if (WithinDomain(email2, email1)) {
					intersect.Add(email2);
				}
			}
		}
		else {
			if (email2.IndexOfOrdinal('@') != -1) {
				string _sub = email2.Substring(email2.IndexOfOrdinal('@') + 1);
				if (_sub.EqualsIgnoreCase(email1)) {
					intersect.Add(email2);
				}
			}
			else if (email2.StartsWithOrdinal(".")) {
				if (WithinDomain(email1, email2)) {
					intersect.Add(email1);
				}
			}
			else {
				if (email1.EqualsIgnoreCase(email2)) {
					intersect.Add(email1);
				}
			}
		}
	}

	private static void CheckExcludedURI(Set<object> excluded, string uri) {
		if (excluded.IsEmpty()) {
			return;
		}
		CheckURIHost(uri);
		if (IsURIConstrained(excluded, uri)) {
			throw new NameConstraintValidatorException("URI is from an excluded subtree.");
		}
	}

	private static Set<object> IntersectURI(Set<object> permitted, Set<object> uris) {
		Set<object> intersect = new HashSet<object>();
		for (Iterator<object> it = uris.Iterator(); it.HasNext(); ) {
			string uri = ExtractNameAsString((GeneralSubtree)it.Next());
			if (permitted == null) {
				intersect.Add(uri);
			}
			else {
				Iterator<object> _iter = permitted.Iterator();
				while (_iter.HasNext()) {
					string _permitted = (string)_iter.Next();
					IntersectURI(_permitted, uri, intersect);
				}
			}
		}
		return intersect;
	}

	private static Set<object> UnionURI(Set<object> excluded, string uri) {
		if (excluded.IsEmpty()) {
			excluded.Add(uri);
			return excluded;
		}
		Set<object> union = new HashSet<object>();
		Iterator<object> _iter = excluded.Iterator();
		while (_iter.HasNext()) {
			string _excluded = (string)_iter.Next();
			UnionURI(_excluded, uri, union);
		}
		return union;
	}

	private static void IntersectURI(string email1, string email2, Set<object> intersect) {
		// email1 is a particular address
		if (email1.IndexOfOrdinal('@') != -1) {
			string _sub = email1.Substring(email1.IndexOfOrdinal('@') + 1);
			// both are a particular mailbox
			if (email2.IndexOfOrdinal('@') != -1) {
				if (email1.EqualsIgnoreCase(email2)) {
					intersect.Add(email1);
				}
			}
			else if (email2.StartsWithOrdinal(".")) {
				if (WithinDomain(_sub, email2)) {
					intersect.Add(email1);
				}
			}
			else {
				if (_sub.EqualsIgnoreCase(email2)) {
					intersect.Add(email1);
				}
			}
		}
		else if (email1.StartsWithOrdinal(".")) {
			if (email2.IndexOfOrdinal('@') != -1) {
				string _sub = email2.Substring(email2.IndexOfOrdinal('@') + 1);
				if (WithinDomain(_sub, email1)) {
					intersect.Add(email2);
				}
			}
			else if (email2.StartsWithOrdinal(".")) {
				if (IsDNSConstrained(email2, email1)) {
					intersect.Add(email1);
				}
				else if (WithinDomain(email2, email1)) {
					intersect.Add(email2);
				}
				else {
					// No intersection
				}
			}
			else {
				if (WithinDomain(email2, email1)) {
					intersect.Add(email2);
				}
			}
		}
		else {
			if (email2.IndexOfOrdinal('@') != -1) {
				string _sub = email2.Substring(email2.IndexOfOrdinal('@') + 1);
				if (_sub.EqualsIgnoreCase(email1)) {
					intersect.Add(email2);
				}
			}
			else if (email2.StartsWithOrdinal(".")) {
				if (WithinDomain(email1, email2)) {
					intersect.Add(email1);
				}
			}
			else {
				if (email1.EqualsIgnoreCase(email2)) {
					intersect.Add(email1);
				}
			}
		}
	}

	private static void CheckPermittedURI(Set<object> permitted, string uri) {
		if (permitted == null || (uri.Length == 0 && permitted.Size() == 0)) {
			return;
		}
		CheckURIHost(uri);
		if (!IsURIConstrained(permitted, uri)) {
			throw new NameConstraintValidatorException("URI is not from a permitted subtree.");
		}
	}

	private static bool IsURIConstrained(Set<object> constraints, string uri) {
		Iterator<object> it = constraints.Iterator();
		while (it.HasNext()) {
			string constraint = ((string)it.Next());
			if (IsURIConstrained(constraint, uri)) {
				return true;
			}
		}
		return false;
	}

	private static bool IsURIConstrained(string constraint, string uri) {
		// Strip an RFC 1034 root-label trailing dot from the host, matching the dNSName path, so a
		// URI host such as "competitor.example." cannot slip past a "competitor.example" constraint.
		string host = StripTrailingDot(ExtractHostFromURL(uri));
		// in sub domain or domain
		if (constraint.StartsWithOrdinal(".")) {
			return WithinDomain(host, constraint);
		}
		// a host
		return host.EqualsIgnoreCase(StripTrailingDot(constraint));
	}

	private static string ExtractHostFromURL(string url) {
		string sub = ExtractHostPort(url);
		if (sub.StartsWithOrdinal("[")) {
			int closeBracket = sub.IndexOfOrdinal(']');
			if (closeBracket > 0) {
				return sub.SubstringTo(1, closeBracket);
			}
			return sub.Substring(1);
		}
		int portColon = sub.LastIndexOfOrdinal(':');
		if (portColon >= 0) {
			sub = sub.SubstringTo(0, portColon);
		}
		return sub;
	}

	// the authority of the URL without any userinfo: host [ ":" port ]
	private static string ExtractHostPort(string url) {
		// RFC 3986 §3.2 authority structure:
		//   authority = [ userinfo "@" ] host [ ":" port ]
		// The strip order is: scheme → "//" → path/query/fragment terminator → userinfo (last '@') → host
		// with optional bracketed IPv6 / trailing ":port".
		string sub = url;
		int schemeEnd = sub.IndexOfOrdinal(':');
		if (schemeEnd >= 0) {
			sub = sub.Substring(schemeEnd + 1);
		}
		if (sub.StartsWithOrdinal("//")) {
			sub = sub.Substring(2);
		}
		for (int i = 0; i < sub.Length; ++i) {
			char c = sub[i];
			if (c == '/' || c == '?' || c == '#') {
				sub = sub.SubstringTo(0, i);
				break;
			}
		}
		int atPos = sub.LastIndexOfOrdinal('@');
		if (atPos >= 0) {
			sub = sub.Substring(atPos + 1);
		}
		return sub;
	}

	/// <summary>Returns the maximum IP address.</summary>
	/// <param name="ip1">The first IP address.</param>
	/// <param name="ip2">The second IP address.</param>
	/// <returns>The maximum IP address.</returns>
	private static byte[] Max(byte[] ip1, byte[] ip2) {
		return CompareTo(ip1, ip2) > 0 ? ip1 : ip2;
	}

	/// <summary>Returns the minimum IP address.</summary>
	/// <param name="ip1">The first IP address.</param>
	/// <param name="ip2">The second IP address.</param>
	/// <returns>The minimum IP address.</returns>
	private static byte[] Min(byte[] ip1, byte[] ip2) {
		return CompareTo(ip1, ip2) < 0 ? ip1 : ip2;
	}

	/// <summary>
	/// Compares IP address <c>ip1</c> with <c>ip2</c>. If ip1
	/// is equal to ip2 0 is returned. If ip1 is bigger 1 is returned, -1
	/// otherwise.
	/// </summary>
	/// <param name="ip1">The first IP address.</param>
	/// <param name="ip2">The second IP address.</param>
	/// <returns>0 if ip1 is equal to ip2, 1 if ip1 is bigger, -1 otherwise.</returns>
	private static int CompareTo(byte[] ip1, byte[] ip2) {
		for (int i = 0; i < ip1.Length; i++) {
			int t1 = ip1[i] & 0xFF;
			int t2 = ip2[i] & 0xFF;
			if (t1 < t2) {
				return -1;
			}
			if (t1 > t2) {
				return 1;
			}
		}
		return 0;
	}

	/// <summary>
	/// Returns the logical OR of the IP addresses <c>ip1</c> and
	/// <c>ip2</c>.
	/// </summary>
	/// <param name="ip1">The first IP address.</param>
	/// <param name="ip2">The second IP address.</param>
	/// <returns>The OR of <c>ip1</c> and <c>ip2</c>.</returns>
	private static byte[] Or(byte[] ip1, byte[] ip2) {
		byte[] temp = new byte[ip1.Length];
		for (int i = 0; i < ip1.Length; i++) {
			temp[i] = (byte)((sbyte)ip1[i] | (sbyte)ip2[i]);
		}
		return temp;
	}

	private static int HashCollection(Collection<object> coll) {
		if (coll == null) {
			return 0;
		}
		int hash = 0;
		Iterator<object> it1 = coll.Iterator();
		while (it1.HasNext()) {
			object o = it1.Next();
			if (o is byte[]) {
				hash += Arrays.HashCode((byte[])o);
			}
			else {
				hash += o.GetHashCode();
			}
		}
		return hash;
	}

	private static bool CollectionsAreEqual(Collection<object> coll1, Collection<object> coll2) {
		if (coll1 == coll2) {
			return true;
		}
		if (coll1 == null || coll2 == null) {
			return false;
		}
		if (coll1.Size() != coll2.Size()) {
			return false;
		}
		Iterator<object> it1 = coll1.Iterator();
		while (it1.HasNext()) {
			object a = it1.Next();
			Iterator<object> it2 = coll2.Iterator();
			bool found = false;
			while (it2.HasNext()) {
				object b = it2.Next();
				if (Equals(a, b)) {
					found = true;
					break;
				}
			}
			if (!found) {
				return false;
			}
		}
		return true;
	}

	private static bool Equals(object o1, object o2) {
		if (o1 == o2) {
			return true;
		}
		if (o1 == null || o2 == null) {
			return false;
		}
		if (o1 is byte[] && o2 is byte[]) {
			return Arrays.AreEqual((byte[])o1, (byte[])o2);
		}
		else {
			return o1.Equals(o2);
		}
	}

	/// <summary>Stringifies an IPv4 or v6 address with subnet mask.</summary>
	/// <param name="ip">The IP with subnet mask.</param>
	/// <returns>The stringified IP address.</returns>
	private static string StringifyIP(byte[] ip) {
		StringBuilder temp = new StringBuilder();
		for (int i = 0; i < ip.Length / 2; i++) {
			if (temp.Length() > 0) {
				temp.Append(".");
			}
			temp.Append(Integer.ToString(ip[i] & 0x00FF));
		}
		temp.Append("/");
		bool first = true;
		for (int i = ip.Length / 2; i < ip.Length; i++) {
			if (first) {
				first = false;
			}
			else {
				temp.Append(".");
			}
			temp.Append(Integer.ToString(ip[i] & 0x00FF));
		}
		return temp.ToString();
	}

	private static string StringifyIPCollection(Set<object> ips) {
		StringBuilder temp = new StringBuilder();
		temp.Append("[");
		for (Iterator<object> it = ips.Iterator(); it.HasNext(); ) {
			if (temp.Length() > 1) {
				temp.Append(",");
			}
			temp.Append(StringifyIP((byte[])it.Next()));
		}
		temp.Append("]");
		return temp.ToString();
	}

	private static string StringifyOtherNameCollection(Set<object> otherNames) {
		StringBuilder temp = new StringBuilder();
		temp.Append("[");
		for (Iterator<object> it = otherNames.Iterator(); it.HasNext(); ) {
			if (temp.Length() > 1) {
				temp.Append(",");
			}
			OtherName otherName = OtherName.GetInstance(it.Next());
			temp.Append(otherName.TypeID.Id);
			temp.Append(":");
			try {
				// -DM Hex.toHexString
				temp.Append(Hex.ToHexString(otherName.Value.ToAsn1Object().GetEncoded()));
			}
			catch (System.IO.IOException e) {
				temp.Append(Strings.Of(e));
			}
		}
		temp.Append("]");
		return temp.ToString();
	}

	public override string ToString() {
		StringBuilder temp = new StringBuilder();
		AddLine(temp, "permitted:");
		if (permittedSubtreesDN != null) {
			AddLine(temp, "DN:");
			AddLine(temp, permittedSubtreesDN.ToString());
		}
		if (permittedSubtreesDNS != null) {
			AddLine(temp, "DNS:");
			AddLine(temp, permittedSubtreesDNS.ToString());
		}
		if (permittedSubtreesEmail != null) {
			AddLine(temp, "Email:");
			AddLine(temp, permittedSubtreesEmail.ToString());
		}
		if (permittedSubtreesURI != null) {
			AddLine(temp, "URI:");
			AddLine(temp, permittedSubtreesURI.ToString());
		}
		if (permittedSubtreesIP != null) {
			AddLine(temp, "IP:");
			AddLine(temp, StringifyIPCollection(permittedSubtreesIP));
		}
		if (permittedSubtreesOtherName != null) {
			AddLine(temp, "OtherName:");
			AddLine(temp, StringifyOtherNameCollection(permittedSubtreesOtherName));
		}
		AddLine(temp, "excluded:");
		if (!excludedSubtreesDN.IsEmpty()) {
			AddLine(temp, "DN:");
			AddLine(temp, excludedSubtreesDN.ToString());
		}
		if (!excludedSubtreesDNS.IsEmpty()) {
			AddLine(temp, "DNS:");
			AddLine(temp, excludedSubtreesDNS.ToString());
		}
		if (!excludedSubtreesEmail.IsEmpty()) {
			AddLine(temp, "Email:");
			AddLine(temp, excludedSubtreesEmail.ToString());
		}
		if (!excludedSubtreesURI.IsEmpty()) {
			AddLine(temp, "URI:");
			AddLine(temp, excludedSubtreesURI.ToString());
		}
		if (!excludedSubtreesIP.IsEmpty()) {
			AddLine(temp, "IP:");
			AddLine(temp, StringifyIPCollection(excludedSubtreesIP));
		}
		if (!excludedSubtreesOtherName.IsEmpty()) {
			AddLine(temp, "OtherName:");
			AddLine(temp, StringifyOtherNameCollection(excludedSubtreesOtherName));
		}
		return temp.ToString();
	}

	private static void AddLine(StringBuilder sb, string str) {
		sb.Append(str).Append(global::Org.BouncyCastle.Utilities.Strings.LineSeparator());
	}

	private static string ExtractNameAsString(GeneralSubtree subtree) {
		return ExtractNameAsString(subtree.Base.Name);
	}

	private static string ExtractNameAsString(Asn1Encodable nameValue) {
		return Asn1ia5String.GetInstance(nameValue).String;
	}
}
