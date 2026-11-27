# Authorization flows

Permission middleware checks a centralized role mapping. The role lookup for each authenticated request means changes take effect at the next authentication check. An already executing request retains its earlier identity snapshot.

Managers can list users and read all documents. Managers can mutate only their own documents. Admins can list users, assign roles, and read, update or delete any document. Everyone creates documents in their own name. The permission catalog reserves `users:delete` for administrators. The API contract provides no user-delete route.

RBAC controls the operation. Resource checks control access to the requested row. Without ownership predicates, two users with the same update permission could update each other's documents. That is Broken Object Level Authorization (BOLA). Foreign and missing documents give the same 404. Writes apply the ownership restriction in the same SQL statement as the mutation.

## Permission checking

```mermaid
flowchart TD
  Identity[Authenticated identity] --> R[Read current role]
  R --> P{Route grants role and permission?}
  P -->|No| Deny[403]
  P -->|Yes| Handler[Execute resource policy]
```

## Ownership checking

```mermaid
flowchart TD
  Start[Permission granted] --> Scope[Derive document scope from operation and role]
  Scope --> Query[Query or mutate with ID and scope predicates]
  Query --> Found{Row visible in scope?}
  Found -->|No| Missing[404]
  Found -->|Yes| Done[Return result]
```
