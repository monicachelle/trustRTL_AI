module shift_reg_clean (
    input  wire       clk,
    input  wire       rst,
    input  wire       din,
    output reg  [3:0] q
);
    always @(posedge clk or posedge rst) begin
        if (rst)
            q <= 4'b0000;
        else
            q <= {q[2:0], din};
    end
endmodule
