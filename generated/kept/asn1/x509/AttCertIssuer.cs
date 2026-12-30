using System;

namespace Org.BouncyCastle.Asn1.X509
{
    partial class AttCertIssuer
    {

        /// <summary>Return an <see cref="AttCertIssuer"/> from the given element, if it is one.</summary>
        /// <param name="element">The element.</param>
        /// <returns>
        /// The <see cref="AttCertIssuer"/>, or null if <paramref name="element"/> is of another type.
        /// </returns>
        /// <exception cref="ArgumentNullException"><paramref name="element"/> is null.</exception>
        public static AttCertIssuer GetOptional(Asn1Encodable element)
        {
            if (element == null)
                throw new ArgumentNullException(nameof(element));

            if (element is AttCertIssuer attCertIssuer)
                return attCertIssuer;

            GeneralNames v1Form = GeneralNames.GetOptional(element);
            if (v1Form != null)
                return new AttCertIssuer(v1Form);

            Asn1TaggedObject taggedObject = Asn1TaggedObject.GetOptional(element);
            if (taggedObject != null)
            {
                if (taggedObject.HasContextTag(0))
                    return new AttCertIssuer(V2Form.GetTagged(taggedObject, false));
            }

            // TODO[api] Remove this handler
            V2Form v2Form = V2Form.GetOptional(element);
            if (v2Form != null)
                return new AttCertIssuer(v2Form);

            return null;
        }

        /// <summary>Return an <see cref="AttCertIssuer"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="AttCertIssuer"/>.</returns>
        public static AttCertIssuer GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            Asn1Utilities.GetTaggedChoice(taggedObject, declaredExplicit, GetInstance);
    }
}
