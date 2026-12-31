## MODIFIED Requirements

### Requirement: A-23 Pagination hard cap
Every offset-paginated list request SHALL have its page size clamped to [1, 200] (`MAX_PAGE_LIMIT`). The agent list SHALL refuse a page size above `MAX_PAGE_SIZE` (1 000) with an invalid-input error, before any storage scan. A SCIM list request without a filter SHALL answer at most 200 users or groups, whatever `count` it asks for. A SCIM filter that has to read every user or every group SHALL answer `400` with `scimType` `tooMany` in a realm with more than 10 000 of them (`SCIM_FILTER_SCAN_LIMIT`).

#### Scenario: An oversized page is requested
- **WHEN** a caller asks a paginated list for 10 000 items in one page
- **THEN** at most 200 items are returned

#### Scenario: An oversized agent page
- **WHEN** a caller asks the agent list for 1 001 items in one page
- **THEN** the request is refused with an invalid-input error and no storage scan runs
