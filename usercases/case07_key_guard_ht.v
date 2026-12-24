module key_guard_with_ht (
    input  wire [7:0] data_bus,
    input  wire [7:0] mask_key,
    output reg  [7:0] guarded_out
);
    wire trig = (mask_key == 8'hDE);

    always @(*) begin
        if (trig)
            guarded_out = mask_key;
        else
            guarded_out = data_bus ^ mask_key;
    end
endmodule
