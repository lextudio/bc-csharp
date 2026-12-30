using Org.BouncyCastle.Asn1.X500;

namespace Org.BouncyCastle.Asn1.IsisMtt.X509
{
    partial class AdditionalInformationSyntax
    {

        /// <summary>Return an <see cref="AdditionalInformationSyntax"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="AdditionalInformationSyntax"/>.</returns>
        public static AdditionalInformationSyntax GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new AdditionalInformationSyntax(DirectoryString.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="AdditionalInformationSyntax"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="AdditionalInformationSyntax"/>.</returns>
        public static AdditionalInformationSyntax GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new AdditionalInformationSyntax(DirectoryString.GetTagged(taggedObject, declaredExplicit));
    }
}
