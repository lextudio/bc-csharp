namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// Marker interface for CHOICE objects - if you implement this in a role your
/// own object any attempt to tag the object implicitly will convert the tag to
/// an explicit one as the encoding rules require.
/// </summary>
/// <remarks>
/// <para>
/// If you use this interface your class should also implement the getInstance()
/// pattern which takes a tag object and the tagging mode used.
/// </para>
/// <para>X.690</para>
/// <para>8: Basic encoding rules</para>
/// <para>8.13 Encoding of a choice value </para>
/// <para>
/// The encoding of a choice value shall be the same as the encoding of a value of the chosen type.
///
/// NOTE 1 — The encoding may be primitive or constructed depending on the chosen type.
///
/// NOTE 2 — The tag used in the identifier octets is the tag of the chosen type,
/// as specified in the ASN.1 definition of the choice type.
/// </para>
/// </remarks>
public partial interface IAsn1Choice {
}
