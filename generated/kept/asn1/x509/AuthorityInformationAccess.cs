using System;
using System.Text;

using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Asn1.X509
{
    partial class AuthorityInformationAccess
    {

        /// <summary>Return an <see cref="AuthorityInformationAccess"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="AuthorityInformationAccess"/>.</returns>
        public static AuthorityInformationAccess GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new AuthorityInformationAccess(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="AuthorityInformationAccess"/> from the given element, if it is one.</summary>
        /// <param name="element">The element.</param>
        /// <returns>
        /// The <see cref="AuthorityInformationAccess"/>, or null if <paramref name="element"/> is of another type.
        /// </returns>
        /// <exception cref="ArgumentNullException"><paramref name="element"/> is null.</exception>
        public static AuthorityInformationAccess GetOptional(Asn1Encodable element)
        {
            if (element == null)
                throw new ArgumentNullException(nameof(element));

            if (element is AuthorityInformationAccess authorityInformationAccess)
                return authorityInformationAccess;

            Asn1Sequence asn1Sequence = Asn1Sequence.GetOptional(element);
            if (asn1Sequence != null)
                return new AuthorityInformationAccess(asn1Sequence);

            return null;
        }

        /// <summary>Return an <see cref="AuthorityInformationAccess"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="AuthorityInformationAccess"/>.</returns>
        public static AuthorityInformationAccess GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new AuthorityInformationAccess(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
