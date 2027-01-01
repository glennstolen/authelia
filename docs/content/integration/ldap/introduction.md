---
# SPDX-FileCopyrightText: 2026 Authelia
#
# SPDX-License-Identifier: Apache-2.0

title: "LDAP"
description: "An introduction into integrating Authelia with LDAP."
summary: "An introduction into integrating Authelia with LDAP."
date: 2024-03-14T06:00:14+11:00
draft: false
images: []
weight: 751
toc: true
aliases:
  - '/reference/guides/ldap/'
  - '/r/ldap'
seo:
  title: "" # custom title (optional)
  description: "" # custom description (recommended)
  canonical: "" # custom canonical URL (optional)
  noindex: false # false (default) or true
---

## Binding

When it comes to LDAP there are several considerations for deciding how to bind to the LDAP server.

### Unauthenticated Binding

The most insecure method is unauthenticated binds. They are generally considered insecure due to the fact allowing them
at all ensures anyone with any level of network access can easily obtain objects and their attributes.

Authelia does support unauthenticated binds but it is not by default, you must configure the
[permit_unauthenticated_bind](../../configuration/first-factor/ldap.md#permit_unauthenticated_bind) configuration
option.

### End-User Binding

One method to bind to the server that is favored by a lot of people is binding to the LDAP server as the end user. While
this is more secure than methods such as [Unauthenticated Binding](#unauthenticated-binding) the drawback is that it can
only be used securely at the time the user enters their credentials. Storing a password in memory in general is not very
secure and prone to breakage due to outside influences (i.e. the user changes their password).

In addition, this method is not compatible with the password reset / forgot password flow at all (not to be confused
with a change password flow).

Authelia doesn't currently support such a binding method excluding for checking user passwords.

### Service-User Binding

This is the most common method of binding to LDAP. This involves setting up a special service user with a complex
password which has the minimum permissions required to do the tasks required.

Authelia primarily supports this method.

## Implementation Guide

The following implementations exist:

- `custom`:
  - Not specific to any particular LDAP provider
- `activedirectory`:
  - Specific configuration defaults for [Active Directory]
  - Special implementation details:
    - Includes a special encoding format required for changing passwords with [Active Directory]
- `rfc2307bis`:
  - Specific configuration defaults for [RFC2307bis]
  - No special implementation details
- `freeipa`:
  - Specific configuration defaults for [FreeIPA]
  - No special implementation details
- `lldap`:
  - Specific configuration defaults for [lldap]
  - No special implementation details
- `glauth`:
  - Specific configuration defaults for [GLAuth]
  - No special implementation details

### Group Search Modes

There are currently three group search modes that exist.

#### Search Mode: filter

The `filter` search mode is the default search mode. Generally this is recommended.

#### Search Mode: memberof

The `memberof` search mode is a special search mode. Generally this is discouraged and is currently experimental.

Some systems provide a `memberOf` attribute which may include additional groups that the user is a member of. This
search mode allows using this attribute as a method to determine their groups. How it works is the search is performed
against the base with the subtree scope and the groups filter must include one of the `{memberof:*}` replacements, and
the distinguished names of the results from the search are compared (case-insensitive) against the users `memberOf`
attribute to determine if they are members.

This means:

1. The groups still must be in the search base that you have configured.
2. The `memberOf` attribute _**MUST**_ include the distinguished name of the group.
3. If the `{memberof:dn}` replacement is used:
   1. The distinguished name _**MUST**_ be searchable by your directory server.
4. The first relative distinguished name of the distinguished name _**MUST**_ be search

#### Search Mode: attribute

The `attribute` search mode reads the groups from the `memberOf` attribute of the user, which the search for the user
has already returned, and does not search for groups at all. This is useful with a directory server which has to read
every member of a group in order to answer a group search, as that takes longer the more members the groups have.

The name of a group is the value of the first relative distinguished name of each `memberOf` value. For example
`CN=abc,OU=groups,DC=example,DC=com` is the group `abc`.

This means:

1. The [member_of](../../configuration/first-factor/ldap.md#member_of) attribute _**MUST**_ be configured.
2. The directory server _**MUST**_ return every group of the user in the `memberOf` attribute, and the user Authelia
   binds as _**MUST**_ be permitted to read it. A user without the attribute has no groups, as Authelia can't tell this
   apart from a user who is not a member of any group. In particular [Active Directory] does not include the primary
   group of the user.
3. Every group _**MUST**_ be directly below the base that you have configured for the groups, which is compared
   case-insensitive, and the attribute of its first relative distinguished name _**MUST**_ be the
   [group_name](../../configuration/first-factor/ldap.md#group_name) attribute.
4. The groups filter is not used, so any other condition in it has no effect.

If a single `memberOf` value does not meet these requirements the lookup of the user fails. It's not skipped, as an
access control rule which denies the members of that group would otherwise no longer apply to the user. As with any
other failed lookup the user can't sign in, and a user who is already signed in keeps the groups they had until a lookup
succeeds.

### Filter replacements

Various replacements occur in the user and groups filter. The replacements either occur at startup or upon an LDAP
search which is indicated by the phase column.

The phases exist to optimize performance. The replacements in the startup phase are replaced once before the connection
is ever established. In addition to this, during the startup phase we purposefully check the filters for which search
phase replacements exist so we only have to check if the replacement is necessary once, and we don't needlessly perform
every possible replacement on every search regardless of if it's needed or not.

#### General filter replacements

|          Placeholder           |  Phase  |                 Replacement                 |
| :----------------------------: | :-----: | :-----------------------------------------: |
| {distinguished_name_attribute} | startup | The configured distinguished name attribute |
|      {username_attribute}      | startup |      The configured username attribute      |
|        {mail_attribute}        | startup |        The configured mail attribute        |
|    {display_name_attribute}    | startup |    The configured display name attribute    |
|     {member_of_attribute}      | startup |     The configured member of attribute      |
|            {input}             | search  |      The input into the username field      |

#### Users filter replacements

|       Placeholder        | Phase  |                                                   Replacement                                                    |
| :----------------------: | :----: | :--------------------------------------------------------------------------------------------------------------: |
| {date-time:generalized}  | search |          The current UTC time formatted as a LDAP generalized time in the format of `20060102150405.0Z`          |
|     {date-time:unix}     | search |                                    The current time formatted as a Unix epoch                                    |
| {date-time:microsoft-nt} | search | The current time formatted as a Microsoft NT epoch which is used by some Microsoft [Active Directory] attributes |

#### Groups filter replacements

|  Placeholder   | Phase  |                                                                     Replacement                                                                      |
| :------------: | :----: | :--------------------------------------------------------------------------------------------------------------------------------------------------: |
|   {username}   | search |                                      The username from the profile lookup obtained from the username attribute                                       |
|      {dn}      | search |                                                    The distinguished name from the profile lookup                                                    |
| {memberof:dn}  | search |                                                            See the detailed section below                                                            |
| {memberof:rdn} | search | Only allowed with the `memberof` search method and contains the first relative distinguished name of every `memberOf` entry a use has in parenthesis |

##### memberof:dn

Requirements:

1. Must be using the `memberof` search mode.
2. Must have the distinguished name attribute configured in Authelia.
3. Directory server must support searching by the distinguished name attribute (many directory services _**DO NOT**_
   have a distinguished name attribute).

##### memberof:rdn

Requirements:

1. Must be using the `memberof` search mode.
2. Directory server must support searching by the first relative distinguished name as an attribute.

Splits every `memberOf` value to obtain the first relative distinguished name and joins all of those after surrounding
them in parentheses. This makes the general suggested filter pattern for this particular replacement
`(|{memberof:rdn})`. The format of this value is as follows:

```text
(<RDN>)
```

For example if the user has the following distinguished names in their object:

- `CN=abc,OU=groups,DC=example,DC=com`
- `CN=xyz,OU=groups,DC=example,DC=com`

The value will be replaced with `(CN=abc)(CN=xyz)` which using the suggested pattern for the filter becomes
`(|(CN=abc)(CN=xyz))` which will then return any user that as a `CN` of `abc` or `xyz`.

[Active Directory]: https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/active-directory-domain-services
[FreeIPA]: https://www.freeipa.org/
[lldap]: https://github.com/lldap/lldap
[GLAuth]: https://glauth.github.io/
[RFC2307bis]: https://datatracker.ietf.org/doc/html/draft-howard-rfc2307bis-02
