namespace Org.BouncyCastle.Asn1.X509;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using Asn1Utilities = Org.BouncyCastle.Asn1.Asn1Utilities;
using Asn1ia5String = Org.BouncyCastle.Asn1.Asn1ia5String;
using DerIA5String = Org.BouncyCastle.Asn1.DerIA5String;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerOctetString = Org.BouncyCastle.Asn1.DerOctetString;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using IAsn1Choice = Org.BouncyCastle.Asn1.IAsn1Choice;
using X500Name = Org.BouncyCastle.Asn1.X500.X500Name;

/// <summary>The GeneralName object.</summary>
/// <remarks>
/// <code>
/// GeneralName ::= CHOICE {
///      otherName                       [0]     OtherName,
///      rfc822Name                      [1]     IA5String,
///      dNSName                         [2]     IA5String,
///      x400Address                     [3]     ORAddress,
///      directoryName                   [4]     Name,
///      ediPartyName                    [5]     EDIPartyName,
///      uniformResourceIdentifier       [6]     IA5String,
///      iPAddress                       [7]     OCTET STRING,
///      registeredID                    [8]     OBJECT IDENTIFIER}
///
/// OtherName ::= SEQUENCE {
///      type-id    OBJECT IDENTIFIER,
///      value      [0] EXPLICIT ANY DEFINED BY type-id }
///
/// EDIPartyName ::= SEQUENCE {
///      nameAssigner            [0]     DirectoryString OPTIONAL,
///      partyName               [1]     DirectoryString }
///
/// Name ::= CHOICE { RDNSequence }
/// </code>
/// </remarks>
public partial class GeneralName : Asn1Encodable, IAsn1Choice {
	public const int OtherName = 0;

	public const int Rfc822Name = 1;

	public const int DnsName = 2;

	public const int X400Address = 3;

	public const int DirectoryName = 4;

	public const int EdiPartyName = 5;

	public const int UniformResourceIdentifier = 6;

	public const int IPAddress = 7;

	public const int RegisteredID = 8;

	private Asn1Encodable obj;

	private int tag;

	/// <remarks>Deprecated. use X500Name constructor.</remarks>
	public GeneralName(X509Name dirName) {
		this.obj = X500Name.GetInstance(dirName);
		this.tag = 4;
	}

	public GeneralName(X500Name dirName) {
		this.obj = dirName;
		this.tag = 4;
	}

	/// <summary>
	/// When the subjectAltName extension contains an Internet mail address,
	/// the address MUST be included as an rfc822Name. The format of an
	/// rfc822Name is an "addr-spec" as defined in RFC 822 [RFC 822].
	///
	/// When the subjectAltName extension contains a domain name service
	/// label, the domain name MUST be stored in the dNSName (an IA5String).
	/// The name MUST be in the "preferred name syntax," as specified by RFC
	/// 1034 [RFC 1034].
	///
	/// When the subjectAltName extension contains a URI, the name MUST be
	/// stored in the uniformResourceIdentifier (an IA5String). The name MUST
	/// be a non-relative URL, and MUST follow the URL syntax and encoding
	/// rules specified in [RFC 1738].  The name must include both a scheme
	/// (e.g., "http" or "ftp") and a scheme-specific-part.  The scheme-
	/// specific-part must include a fully qualified domain name or IP
	/// address as the host.
	///
	/// When the subjectAltName extension contains a iPAddress, the address
	/// MUST be stored in the octet string in "network byte order," as
	/// specified in RFC 791 [RFC 791]. The least significant bit (LSB) of
	/// each octet is the LSB of the corresponding byte in the network
	/// address. For IP Version 4, as specified in RFC 791, the octet string
	/// MUST contain exactly four octets.  For IP Version 6, as specified in
	/// RFC 1883, the octet string MUST contain exactly sixteen octets [RFC
	/// 1883].
	/// </summary>
	public GeneralName(int tag, Asn1Encodable name) {
		this.obj = name;
		this.tag = tag;
	}

	/// <summary>Create a GeneralName for the given tag from the passed in String.</summary>
	/// <param name="tag">tag number</param>
	/// <param name="name">string representation of name</param>
	/// <remarks>
	/// <para>
	/// This constructor can handle:
	/// </para><list type="bullet">
	/// <item><description>rfc822Name
	/// </description></item><item><description>iPAddress
	/// </description></item><item><description>directoryName
	/// </description></item><item><description>dNSName
	/// </description></item><item><description>uniformResourceIdentifier
	/// </description></item><item><description>registeredID
	/// </description></item></list>
	/// For x400Address, otherName and ediPartyName there is no common string
	/// format defined.
	/// <para>
	/// Note: A directory name can be encoded in different ways into a byte
	/// representation. Be aware of this if the byte representation is used for
	/// comparing results.</para><para>Throws <c>IllegalArgumentException</c> if the string encoding is not correct or     *             not supported.</para>
	/// </remarks>
	public GeneralName(int tag, string name) {
		this.tag = tag;
		if (tag == Rfc822Name || tag == DnsName || tag == UniformResourceIdentifier) {
			this.obj = new DerIA5String(name);
		}
		else if (tag == RegisteredID) {
			this.obj = new DerObjectIdentifier(name);
		}
		else if (tag == DirectoryName) {
			this.obj = new X500Name(name);
		}
		else if (tag == IPAddress) {
			byte[] enc = ToGeneralNameEncoding(name);
			if (enc == null) {
				throw new System.ArgumentException("IP Address is invalid");
			}
			this.obj = DerOctetString.WithContents(enc);
		}
		else {
			throw new System.ArgumentException("can't process String for tag: " + tag);
		}
	}

	public static GeneralName GetInstance(object obj) {
		if (obj == null || obj is GeneralName) {
			return (GeneralName)obj;
		}
		if (obj is Asn1TaggedObject) {
			Asn1TaggedObject tagObj = (Asn1TaggedObject)obj;
			if (tagObj.HasContextTag()) {
				int tag = tagObj.TagNo;
				switch (tag) {
				case EdiPartyName:
					{
						// TODO[api] Actually return EDIPartyName instead of only using it for validation
						//                    return new GeneralName(tag, EDIPartyName.getTagged(tagObj, false));
						Asn1Sequence seq = Asn1Sequence.GetTagged(tagObj, false);
						global::Org.BouncyCastle.Asn1.X509.EdiPartyName.GetInstance(seq);
						return new GeneralName(tag, seq);
					}
				case OtherName:
				case X400Address:
					return new GeneralName(tag, Asn1Sequence.GetTagged(tagObj, false));
				case DnsName:
				case Rfc822Name:
				case UniformResourceIdentifier:
					return new GeneralName(tag, Asn1ia5String.GetTagged(tagObj, false));
				case DirectoryName:
					return new GeneralName(tag, X500Name.GetTagged(tagObj, true));
				case IPAddress:
					return new GeneralName(tag, Asn1OctetString.GetTagged(tagObj, false));
				case RegisteredID:
					return new GeneralName(tag, DerObjectIdentifier.GetTagged(tagObj, false));
				}
			}
			throw new System.ArgumentException("unknown tag: " + Asn1Utilities.GetTagText(tagObj));
		}
		if (obj is byte[]) {
			try {
				return GetInstance(Asn1Object.FromByteArray((byte[])obj));
			}
			catch (System.IO.IOException e) {
				throw new System.ArgumentException("unable to parse encoded general name");
			}
		}
		throw new System.ArgumentException("unknown object in getInstance: " + obj.GetType().GetName());
	}

	public static GeneralName GetInstance(Asn1TaggedObject tagObj, bool @explicit) {
		if (!@explicit) {
			throw new System.ArgumentException("choice item must be explicitly tagged");
		}
		return GetInstance(Asn1TaggedObject.GetInstance(tagObj, true));
	}

	public virtual int TagNo {
		get {
			return tag;
		}
	}

	public virtual Asn1Encodable Name {
		get {
			return obj;
		}
	}

	public override string ToString() {
		StringBuilder buf = new StringBuilder();
		buf.Append(tag);
		buf.Append(": ");
		switch (tag) {
		case Rfc822Name:
		case DnsName:
		case UniformResourceIdentifier:
			buf.Append(Asn1ia5String.GetInstance(obj).String);
			break;
		case DirectoryName:
			buf.Append(X500Name.GetInstance(obj).ToString());
			break;
		default:
			buf.Append(obj.ToString());
			break;
		}
		return buf.ToString();
	}

	private byte[] ToGeneralNameEncoding(string ip) {
		if (global::Org.BouncyCastle.Utilities.Net.IPAddress.IsValidIPv6WithNetmask(ip) || global::Org.BouncyCastle.Utilities.Net.IPAddress.IsValidIPv6(ip)) {
			int slashIndex = ip.IndexOfOrdinal('/');
			if (slashIndex < 0) {
				byte[] addr = new byte[16];
				int[] parsedIp = ParseIPv6(ip);
				CopyInts(parsedIp, addr, 0);
				return addr;
			}
			else {
				byte[] addr = new byte[32];
				int[] parsedIp = ParseIPv6(ip.SubstringTo(0, slashIndex));
				CopyInts(parsedIp, addr, 0);
				string mask = ip.Substring(slashIndex + 1);
				if (mask.IndexOfOrdinal(':') > 0) {
					parsedIp = ParseIPv6(mask);
				}
				else {
					parsedIp = ParseMask(mask);
				}
				CopyInts(parsedIp, addr, 16);
				return addr;
			}
		}
		else if (global::Org.BouncyCastle.Utilities.Net.IPAddress.IsValidIPv4WithNetmask(ip) || global::Org.BouncyCastle.Utilities.Net.IPAddress.IsValidIPv4(ip)) {
			int slashIndex = ip.IndexOfOrdinal('/');
			if (slashIndex < 0) {
				byte[] addr = new byte[4];
				ParseIPv4(ip, addr, 0);
				return addr;
			}
			else {
				byte[] addr = new byte[8];
				ParseIPv4(ip.SubstringTo(0, slashIndex), addr, 0);
				string mask = ip.Substring(slashIndex + 1);
				if (mask.IndexOfOrdinal('.') > 0) {
					ParseIPv4(mask, addr, 4);
				}
				else {
					ParseIPv4Mask(mask, addr, 4);
				}
				return addr;
			}
		}
		return null;
	}

	private void ParseIPv4Mask(string mask, byte[] addr, int offset) {
		int maskVal = Integer.ParseInt(mask);
		for (int i = 0; i != maskVal; i++) {
			addr[(i / 8) + offset] = unchecked((byte)(addr[(i / 8) + offset] | (1 << (7 - (i % 8)))));
		}
	}

	private void ParseIPv4(string ip, byte[] addr, int offset) {
		StringTokenizer sTok = new StringTokenizer(ip, "./");
		int index = 0;
		while (sTok.HasMoreTokens()) {
			addr[offset + index++] = (byte)Integer.ParseInt(sTok.NextToken());
		}
	}

	private int[] ParseMask(string mask) {
		int[] res = new int[8];
		int maskVal = Integer.ParseInt(mask);
		for (int i = 0; i != maskVal; i++) {
			res[i / 16] |= 1 << (15 - (i % 16));
		}
		return res;
	}

	private void CopyInts(int[] parsedIp, byte[] addr, int offSet) {
		for (int i = 0; i != parsedIp.Length; i++) {
			addr[(i * 2) + offSet] = (byte)(parsedIp[i] >> 8);
			addr[(i * 2 + 1) + offSet] = (byte)parsedIp[i];
		}
	}

	private int[] ParseIPv6(string ip) {
		StringTokenizer sTok = new StringTokenizer(ip, ":", true);
		int index = 0;
		int[] val = new int[8];
		if (ip[0] == ':' && ip[1] == ':') {
			sTok.NextToken();
			// skip the first one
		}
		int doubleColon = -1;
		while (sTok.HasMoreTokens()) {
			string e = sTok.NextToken();
			if (e.Equals(":")) {
				doubleColon = index;
				val[index++] = 0;
			}
			else {
				if (e.IndexOfOrdinal('.') < 0) {
					val[index++] = Integer.ParseInt(e, 16);
					if (sTok.HasMoreTokens()) {
						sTok.NextToken();
					}
				}
				else {
					StringTokenizer eTok = new StringTokenizer(e, ".");
					string t0 = eTok.NextToken();
					string t1 = eTok.NextToken();
					string t2 = eTok.NextToken();
					string t3 = eTok.NextToken();
					val[index++] = Integer.ParseInt(t0) << 8 | Integer.ParseInt(t1);
					val[index++] = Integer.ParseInt(t2) << 8 | Integer.ParseInt(t3);
				}
			}
		}
		if (index != val.Length) {
			JavaSystem.Arraycopy(val, doubleColon, val, val.Length - (index - doubleColon), index - doubleColon);
			for (int i = doubleColon; i != val.Length - (index - doubleColon); i++) {
				val[i] = 0;
			}
		}
		return val;
	}

	public override Asn1Object ToAsn1Object() {
		// directoryName is explicitly tagged as it is a CHOICE
		bool @explicit = (tag == DirectoryName);
		return new DerTaggedObject(@explicit, tag, obj);
	}
}
