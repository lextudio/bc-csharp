using Org.BouncyCastle.Asn1.X509;

namespace Org.BouncyCastle.Asn1.Cmp
{
    partial class CrlAnnContent
    {

        /// <summary>Return an <see cref="CrlAnnContent"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="CrlAnnContent"/>.</returns>
        public static CrlAnnContent GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new CrlAnnContent(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="CrlAnnContent"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="CrlAnnContent"/>.</returns>
        public static CrlAnnContent GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new CrlAnnContent(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));

        /// <summary>Return the CRLs as an array.</summary>
        /// <returns>A new array holding the CRLs.</returns>
        public virtual CertificateList[] ToCertificateListArray() => content.MapElements(CertificateList.GetInstance);
    }
}
