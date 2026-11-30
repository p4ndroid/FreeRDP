#include <string.h>

#include <winpr/crt.h>

#include <freerdp/settings.h>
#include <freerdp/crypto/certificate.h>

#include "../redirection.h"

/* rdp_set_target_certificate() must hand ownership of the cloned certificate to the settings.
 * It used to free the clone after storing it, leaving FreeRDP_RedirectionTargetCertificate
 * dangling. The next settings reset (rdp_reset_runtime_settings() on a second server redirection,
 * e.g. GNOME Remote Desktop's gdm -> user session handover) then freed it a second time. */

static const char pem[] = "-----BEGIN CERTIFICATE-----\n"
                          "MIICvTCCAaWgAwIBAgIEZrM9yjANBgkqhkiG9w0BAQsFADAUMRIwEAYDVQQDDAlt\n"
                          "b3RvcmhlYWQwHhcNMjUwNDE1MTExMjE5WhcNMjYwNDE1MTExMjE5WjAUMRIwEAYD\n"
                          "VQQDDAltb3RvcmhlYWQwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCw\n"
                          "g0tADY3kh5Hi6YsTsQbuaPs50zlTpIv+rCCK3BNIblsIh4cSO1YGdWfB0gP9bUD1\n"
                          "L7mPWRnIiAvwrRA/Mgyo+UgiYj/aE3xxN3adB9/QsUzNrI07o6L8MupV4237txMj\n"
                          "uxVmarB4c7E4wFgSxwbMQPhQtoNNew3bY+EeqhQBMFfYy4z+rg60xl0QHGcMePY/\n"
                          "xz0WMHrIz6FhZfBIr+BGViRtjIchbjcU0HfTSujX+MT0D5MBISe8aiFvrewFItfT\n"
                          "vglriDLeNMiB9U/aRLV8OtW+heGNhi5qSC9JXEW70OFeGAoqtwyRHLnSh38Fo2xv\n"
                          "fEc90zjkCan8usEDKuzBAgMBAAGjFzAVMBMGA1UdJQQMMAoGCCsGAQUFBwMBMA0G\n"
                          "CSqGSIb3DQEBCwUAA4IBAQBY1wkJ6XWduNmTi+UNdcZ5e9GWV/3+SYLtFALwKVrU\n"
                          "KQQbsYnGLfyUKXFc7e9JoZ+UCTJgY3EyL+6p79io+cFeTtpp1RVKljibbeRAP01W\n"
                          "WbcxcHZFKgBlH1KNSeO7iOAPet3aCaVDKl1XSU7fhxtsfBBI9YTtaMZM5e9WhuHK\n"
                          "lL11Un6ePThX+4NG1yYp0X+emqUHd/qaq8IShnU6ajvzoloWGf4vLlDSsuFHJJsK\n"
                          "LnshNFOFGAjp1Se4DjhtUSr6Xofdse+kx9cSQazCZ5vFJNeHkxr0B7ojQ4bN37Tg\n"
                          "2uyfSclCCLnmjcoRMlIGUiL2bevCPDRNRWiblDgx3tGG\n"
                          "-----END CERTIFICATE-----\n";

int TestRedirectionCert(int argc, char* argv[])
{
	int rc = -1;
	rdpSettings* settings = nullptr;
	rdpSettings* original = nullptr;
	rdpCertificate* cert = nullptr;
	char* expected = nullptr;
	char* actual = nullptr;
	size_t elen = 0;
	size_t alen = 0;

	WINPR_UNUSED(argc);
	WINPR_UNUSED(argv);

	settings = freerdp_settings_new(0);
	original = freerdp_settings_clone(settings);
	cert = freerdp_certificate_new_from_pem(pem);
	if (!settings || !original || !cert)
		goto fail;
	expected = freerdp_certificate_get_pem(cert, &elen);
	if (!expected)
		goto fail;

	/* first redirection */
	if (!rdp_set_target_certificate(settings, cert))
		goto fail;

	/* the stored certificate must still be valid and match what the server sent */
	{
		const rdpCertificate* stored =
		    freerdp_settings_get_pointer(settings, FreeRDP_RedirectionTargetCertificate);
		if (!stored)
			goto fail;
		actual = freerdp_certificate_get_pem(stored, &alen);
		if (!actual || (alen != elen) || (strncmp(actual, expected, elen) != 0))
			goto fail;
	}

	/* second redirection: rdp_reset_runtime_settings() restores the original settings in place,
	 * which frees the stored target certificate */
	if (!freerdp_settings_copy(settings, original))
		goto fail;
	if (freerdp_settings_get_pointer(settings, FreeRDP_RedirectionTargetCertificate))
		goto fail;

	rc = 0;
fail:
	free(actual);
	free(expected);
	freerdp_certificate_free(cert);
	freerdp_settings_free(original);
	freerdp_settings_free(settings);
	return rc;
}
