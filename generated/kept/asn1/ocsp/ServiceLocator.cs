using System;

using Org.BouncyCastle.Asn1.X509;

namespace Org.BouncyCastle.Asn1.Ocsp
{
    partial class ServiceLocator
    {

        /// <summary>Return an <see cref="ServiceLocator"/> from a tagged object.</summary>
        /// <param name="obj">The tagged object.</param>
        /// <param name="explicitly">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="ServiceLocator"/>.</returns>
        public static ServiceLocator GetInstance(Asn1TaggedObject obj, bool explicitly) =>
            new ServiceLocator(Asn1Sequence.GetInstance(obj, explicitly));

        /// <summary>Return an <see cref="ServiceLocator"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="ServiceLocator"/>.</returns>
        public static ServiceLocator GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new ServiceLocator(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));

        /// <summary>Gets the locator value.</summary>
        public AuthorityInformationAccess LocatorValue => locator;
    }
}
